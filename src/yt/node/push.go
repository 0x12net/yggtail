package node

import (
	"context"
	"errors"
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
)

// Push verdicts (section 6.7).
const (
	pushAccepted byte = iota
	pushNotNewer
	pushRejected
)

type pushLimiter struct {
	mu     sync.Mutex
	active int
	last   map[netip.Addr]time.Time
}

// acquire admits one push per source address per interval, at most
// pushConcurrency at a time.
func (l *pushLimiter) acquire(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = map[netip.Addr]time.Time{}
	}
	for a, at := range l.last {
		if now.Sub(at) >= pushInterval {
			delete(l.last, a)
		}
	}
	if _, recent := l.last[ip]; recent || l.active >= pushConcurrency {
		return false
	}
	l.last[ip] = now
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

// receivePush serves one manifest push: excess connections are closed
// without reading, otherwise the envelope is accepted by the rules of
// package trust and the verdict is the only answer.
func (n *runtimeNode) receivePush(c net.Conn, remote net.Addr) {
	if !n.pushes.acquire(remoteIP(remote), time.Now()) {
		return
	}
	defer n.pushes.release()
	_ = c.SetDeadline(time.Now().Add(core.ManifestPushTimeout))
	raw, ok, err := core.ReadManifestPush(c)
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
	}
	n.log.Debugln("Rejected pushed manifest:", err)
	return pushRejected, true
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
