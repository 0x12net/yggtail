package node

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

// Server limits of the manifest push (section 6.7).
const (
	pushConcurrency = 4
	pushInterval    = 10 * time.Second
	// pushPrefixTimeout bounds the wait for the length prefix. Until it
	// arrives a connection holds only the pending-inbound slot of core, not
	// one of the pushConcurrency slots.
	pushPrefixTimeout = 2 * time.Second
	// After the length prefix the body must keep pace: by pushBodyGrace
	// plus one second per pushBodyRate bytes it must have arrived so far,
	// so a push that makes no progress loses its slot within about
	// pushBodyGrace. The largest envelope may take about 7.5 s.
	pushBodyGrace = 2 * time.Second
	pushBodyRate  = 20 << 10 // bytes per second
)

// Push verdicts (section 6.7).
const (
	pushAccepted byte = iota
	pushNotNewer
	pushRejected
)

// pushLimiter admits one push per source network per pushInterval and holds
// at most pushConcurrency pushes past their length prefix.
type pushLimiter struct {
	mu     sync.Mutex
	active int
	last   map[netip.Prefix]time.Time
}

// pushSource is what a push is counted against: an IPv4 or link-local
// address, or the /64 of another IPv6 address.
func pushSource(ip netip.Addr) netip.Prefix {
	// One IPv6 host usually holds a whole /64. IPv4 addresses are counted
	// one by one, as core's admission does: a /24 is shared by unrelated
	// hosts, and by all nodes of one LAN or office range.
	// Link-local addresses of one LAN share fe80::/64 and are counted
	// one by one too.
	bits := 64
	if ip.Is4() || ip.IsLinkLocalUnicast() {
		bits = ip.BitLen()
	}
	ip = ip.WithZone("")
	p, _ := ip.Prefix(bits)
	return p
}

// admit reports whether the network of ip has not pushed within
// pushInterval. It records nothing: a connection that sends no length prefix
// must not lock its whole network out.
func (l *pushLimiter) admit(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for a, at := range l.last {
		if now.Sub(at) >= pushInterval {
			delete(l.last, a)
		}
	}
	_, recent := l.last[pushSource(ip)]
	return !recent
}

// pushed records a push from the network of ip, once its length prefix
// arrived; it reports false when another push of that network got there
// first.
func (l *pushLimiter) pushed(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = map[netip.Prefix]time.Time{}
	}
	src := pushSource(ip)
	if at, recent := l.last[src]; recent && now.Sub(at) < pushInterval {
		return false
	}
	l.last[src] = now
	return true
}

// slot takes one of the pushConcurrency slots; release returns it.
func (l *pushLimiter) slot() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active >= pushConcurrency {
		return false
	}
	l.active++
	return true
}

func (l *pushLimiter) release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.active--
}

func remoteIP(a net.Addr) netip.Addr {
	ap, _ := netip.ParseAddrPort(a.String())
	return ap.Addr().Unmap()
}

// prefixedConn replays the already read length prefix to ReadManifestPush.
type prefixedConn struct {
	net.Conn
	r io.Reader
}

func (c prefixedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// pacedConn sets the read deadline of each body read from the bytes read so
// far, capped by end.
type pacedConn struct {
	net.Conn
	start, end time.Time
	read       int
}

// pushBodyDeadline is when byte read+1 of a body started at start is due.
func pushBodyDeadline(start time.Time, read int) time.Time {
	return start.Add(pushBodyGrace + time.Duration(read+1)*time.Second/pushBodyRate)
}

func (c *pacedConn) Read(b []byte) (int, error) {
	due := pushBodyDeadline(c.start, c.read)
	if due.After(c.end) {
		due = c.end
	}
	_ = c.SetReadDeadline(due)
	n, err := c.Conn.Read(b)
	c.read += n
	return n, err
}

// receivePush serves one manifest push: a source network that pushed within
// pushInterval is closed without reading; the length prefix must arrive
// within pushPrefixTimeout, and only then is a concurrency slot taken, so
// silent connections cannot hold the slots; excess pushes are closed. The
// body must then keep the pace of pushBodyDeadline, so a trickling body
// loses its slot early. The envelope is accepted by the rules of package
// trust and the verdict is the only answer.
func (n *runtimeNode) receivePush(c net.Conn, remote net.Addr) {
	start := time.Now()
	ip := remoteIP(remote)
	if !n.pushes.admit(ip, start) {
		return
	}
	_ = c.SetDeadline(start.Add(pushPrefixTimeout))
	var size [4]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return
	}
	if !n.pushes.pushed(ip, start) || !n.pushes.slot() {
		return
	}
	defer n.pushes.release()
	end := start.Add(core.ManifestPushTimeout)
	_ = c.SetDeadline(end)
	body := &pacedConn{Conn: c, start: time.Now(), end: end}
	raw, ok, err := core.ReadManifestPush(prefixedConn{c, io.MultiReader(bytes.NewReader(size[:]), body)})
	if err != nil {
		return
	}
	verdict := pushRejected
	if ok {
		if verdict, ok = n.acceptPush(raw); !ok {
			return
		}
	}
	_, _ = c.Write([]byte{verdict})
}

func (n *runtimeNode) acceptPush(raw []byte) (byte, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return 0, false
	}
	// The pusher is not a member: the store never records a missed rotation for it.
	err := n.apply(func() error { return n.store.AcceptPushed(raw) })
	switch {
	case err == nil:
		n.log.Infof("Accepted pushed manifest, serial %d", n.view.Load().serial)
		return pushAccepted, true
	case errors.Is(err, trust.ErrNotNewer):
		return pushNotNewer, true
	case errors.Is(err, trust.ErrStateWrite):
		// No verdict: the pusher tries again later.
		logRejected(n.log, "Rejected pushed manifest:", err)
		return 0, false
	}
	n.log.Debugln("Rejected pushed manifest:", err)
	return pushRejected, true
}

// logRejected logs a rejected manifest: at warning level when the node could
// not store it, since the node then stops following the network; once per
// failure, not for the offers the backoff refuses.
func logRejected(log core.Logger, what string, err error) {
	if errors.Is(err, trust.ErrStateWrite) && !errors.Is(err, trust.ErrWriteBackoff) {
		log.Warnln(what, err)
		return
	}
	log.Debugln(what, err)
}

// pushDue reports whether key, a member of the stored manifest, has not
// answered a push of the current serial yet.
func (n *runtimeNode) pushDue(key string) bool {
	v := n.view.Load()
	if v == nil || v.serial == 0 || key == n.self {
		return false
	}
	if _, ok := v.members[key]; !ok {
		return false
	}
	serial, ok := n.pushed.Load(key)
	return !ok || serial.(uint64) != v.serial
}

// prunePushed forgets push verdicts of keys that v no longer lists.
func (n *runtimeNode) prunePushed(v *membership) {
	n.pushed.Range(func(key, _ any) bool {
		if _, ok := v.members[key.(string)]; !ok {
			n.pushed.Delete(key)
		}
		return true
	})
}

// push delivers the stored manifest to key at u. A verdict ends pushes of
// this serial to key; a failure (such as the per-address limit hit by
// another node behind the same NAT) is retried with the next round of dials
// and does not block dialing.
func (n *runtimeNode) push(ctx context.Context, u *url.URL, key string) {
	v := n.view.Load()
	k, err := keys.ParseNodeBytes(key)
	if err != nil {
		return
	}
	verdict, err := n.core.PushManifest(ctx, u, k, v.raw)
	if err != nil {
		n.log.Debugf("Manifest push to %s: %s", u.Host, err)
		return
	}
	n.pushed.Store(key, v.serial)
	switch verdict {
	case pushRejected:
		n.log.Warnf("Manifest serial %d pushed to %s was rejected", v.serial, u.Host)
	default:
		n.log.Debugf("Manifest serial %d pushed to %s: verdict %d", v.serial, u.Host, verdict)
	}
}
