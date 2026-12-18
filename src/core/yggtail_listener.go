package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

// Inbound admission (section 11, item 14). Pending handshakes and manifest
// pushes share a budget across a node's encrypted listeners, including
// multicast listeners; established links have their own per-key limit. Before
// any cryptographic work a connection needs a free slot in that budget, a free
// slot of its source and a token of its source's handshake bucket. A source is
// an IPv4 address, an IPv6 /64, or an IPv6 link-local address on one
// interface (inboundSourceKey). QUIC sources are validated by a Retry before
// they reach admission, so a spoofed Initial costs no slot and no token.
const (
	maxPendingInbound   = 32
	maxPendingPerSource = 8
	// handshakeBurst and handshakeRate bound admitted inbound connections per
	// source. An honest node opens at most 4 links per key (section 13, item
	// 22); a burst of 32 covers several nodes behind one NAT reconnecting at
	// once after a network change. Failed dials back off from 1 s per URI
	// (package linkmgr), so honest retries stay below 2 per second.
	handshakeBurst = 32
	handshakeRate  = 2.0 // tokens per second
	// maxInboundSources bounds the per-source state. Sources beyond it share
	// one entry, so many addresses together get no more than one source.
	maxInboundSources = 1024
	// preAuthTimeout is the one deadline from admission to an authenticated
	// link or the end of a manifest push: TLS or QUIC handshake, metadata and
	// link proof together (section 13, item 9).
	preAuthTimeout = 10 * time.Second
)

type inboundAdmission struct {
	mu        sync.Mutex
	limit     int           // node-wide pending slots
	perSource int           // pending slots of one source
	timeout   time.Duration // pre-authentication deadline
	now       func() time.Time
	pending   int
	sources   map[sourceKey]*inboundSource
	overflow  inboundSource
	pruned    time.Time
}

type inboundSource struct {
	pending int
	tokens  float64
	last    time.Time
}

// inboundPermit is an admitted connection: release frees its slot, deadline
// ends its pre-authentication phase.
type inboundPermit struct {
	release  func()
	deadline time.Time
}

func newInboundAdmission() *inboundAdmission {
	return &inboundAdmission{
		limit:     maxPendingInbound,
		perSource: maxPendingPerSource,
		timeout:   preAuthTimeout,
		now:       time.Now,
		sources:   map[sourceKey]*inboundSource{},
	}
}

// sourceKey names one admission source: an IPv4 address, an IPv6 /64, or a
// link-local address with its zone.
type sourceKey struct {
	prefix netip.Prefix
	zone   string
}

// inboundSourceKey is the source of a: the IPv4 address, or the /64 of an IPv6
// address. Link-local sources (fe80::/10, 169.254.0.0/16) keep the full
// address and the zone, the interface the connection came in on: hosts on a
// LAN share fe80::/64, and one of them must not use up the slots and bucket of
// every multicast peer. Go reports no zone for IPv4, so an IPv4 link-local
// source is its address alone. Addresses that are not IP share the zero key.
func inboundSourceKey(a net.Addr) sourceKey {
	var ip netip.Addr
	var zone string
	switch a := a.(type) {
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
		zone = a.Zone
	case *net.UDPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
		zone = a.Zone
	default:
		if a != nil {
			ap, _ := netip.ParseAddrPort(a.String())
			ip = ap.Addr()
			zone = ip.Zone()
		}
	}
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	if ip.IsLinkLocalUnicast() {
		bits = ip.BitLen()
	} else {
		zone = ""
	}
	p, _ := ip.Prefix(bits)
	return sourceKey{p, zone}
}

func (a *inboundAdmission) admit(addr net.Addr) (inboundPermit, bool) {
	key := inboundSourceKey(addr)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.pending >= a.limit {
		return inboundPermit{}, false
	}
	s := a.source(key, now)
	if s.pending >= a.perSource {
		return inboundPermit{}, false
	}
	s.tokens = min(handshakeBurst, s.tokens+now.Sub(s.last).Seconds()*handshakeRate)
	s.last = now
	if s.tokens < 1 {
		return inboundPermit{}, false
	}
	s.tokens--
	s.pending++
	a.pending++
	return inboundPermit{
		release: sync.OnceFunc(func() {
			a.mu.Lock()
			defer a.mu.Unlock()
			s.pending--
			a.pending--
		}),
		deadline: now.Add(a.timeout),
	}, true
}

// source returns the state of key, creating it with a full bucket. When the
// table is full, idle sources with a full bucket are dropped at most once per
// second; failing that, the new source shares the overflow entry.
func (a *inboundAdmission) source(key sourceKey, now time.Time) *inboundSource {
	if s := a.sources[key]; s != nil {
		return s
	}
	if len(a.sources) >= maxInboundSources && now.Sub(a.pruned) >= time.Second {
		a.pruned = now
		for k, s := range a.sources {
			if s.pending == 0 && now.Sub(s.last).Seconds()*handshakeRate+s.tokens >= handshakeBurst {
				delete(a.sources, k)
			}
		}
	}
	if len(a.sources) >= maxInboundSources {
		if a.overflow.last.IsZero() {
			a.overflow = inboundSource{tokens: handshakeBurst, last: now}
		}
		return &a.overflow
	}
	s := &inboundSource{tokens: handshakeBurst, last: now}
	a.sources[key] = s
	return s
}

// inFlight reports the node-wide pending count.
func (a *inboundAdmission) inFlight() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pending
}

type quicAdmissionKey struct{}

type quicAdmission struct {
	permit inboundPermit
	stop   func() bool
}

// verifyQUICSource makes every QUIC source without an address validation
// token answer a Retry first (RFC 9000, section 8.1.2), so admitQUIC only
// sees addresses that received our packets. A token from an earlier
// connection (NEW_TOKEN) skips the extra round trip; quic-go hands one to
// every client that completes a QUIC handshake, members or not, and it stays
// reusable from the same IP address. quicTokenAge bounds how long such a
// token vouches for an address, so a host that once held an address cannot
// later spend that address's slots with spoofed Initials. An expired token
// costs an honest dialer one Retry round trip.
func verifyQUICSource(net.Addr) bool { return true }

// quicTokenAge is the Transport.MaxTokenAge of authenticated listeners
// (quic-go's default is 24 hours).
const quicTokenAge = 2 * time.Minute

// quic-go calls ConnContext before allocating an incoming connection. Until
// Accept succeeds, quic-go owns cleanup on TLS failure or connection close;
// it ends the handshake within twice HandshakeIdleTimeout (preAuthTimeout).
func (l *links) admitQUIC(ctx context.Context, info *quic.ClientInfo) (context.Context, error) {
	if !info.AddrVerified {
		return nil, errors.New("source address not validated")
	}
	permit, ok := l.admission.admit(info.RemoteAddr)
	if !ok {
		return nil, errors.New("inbound handshake limit reached")
	}
	admission := &quicAdmission{permit, context.AfterFunc(ctx, permit.release)}
	return context.WithValue(ctx, quicAdmissionKey{}, admission), nil
}

func (l *linkQUIC) acceptInboundQUIC(ctx context.Context, qc *quic.Conn, local net.Addr, ch chan *linkQUICStream) {
	var permit inboundPermit
	if l.core.authHandshake {
		admission := qc.Context().Value(quicAdmissionKey{}).(*quicAdmission)
		if !admission.stop() {
			// The connection closed before Accept could take ownership.
			_ = qc.CloseWithError(1, "connection closed")
			return
		}
		permit = admission.permit
	}
	go l.waitForStream(ctx, qc, local, ch, permit)
}

func (l *linkQUIC) waitForStream(ctx context.Context, qc *quic.Conn, local net.Addr, ch chan *linkQUICStream, permit inboundPermit) {
	release := permit.release
	defer func() {
		if release != nil {
			release()
		}
	}()
	var cancel context.CancelFunc
	if permit.deadline.IsZero() {
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
	} else {
		ctx, cancel = context.WithDeadline(ctx, permit.deadline)
	}
	defer cancel()
	qs, err := qc.AcceptStream(ctx)
	if err != nil {
		_ = qc.CloseWithError(1, fmt.Sprintf("stream error: %s", err))
		return
	}
	stream := newLinkQUICStream(qc, qs, local)
	stream.permit = permit // yggtail: carry the permit across stream handoff.
	if !permit.deadline.IsZero() {
		_ = qs.SetDeadline(permit.deadline)
	}
	if l.core.divertManifestPush(stream, permit.deadline) { // yggtail: a manifest push never becomes a link.
		return
	}
	select {
	case ch <- stream:
		release = nil // receiver owns the permit
	case <-ctx.Done():
		_ = qc.CloseWithError(1, "stream not created")
	}
}

// inboundSlot admits an accepted connection before the worker starts. A TLS
// connection gets its pre-authentication deadline here, so the lazy TLS
// handshake, metadata and proof all end by it.
func (l *links) inboundSlot(conn net.Conn) (inboundPermit, bool) {
	if !l.core.authHandshake {
		return inboundPermit{}, true
	}
	switch c := conn.(type) {
	case *linkQUICStream:
		return c.permit, c.permit.release != nil
	case *tls.Conn:
		permit, ok := l.admission.admit(c.RemoteAddr())
		if ok {
			_ = c.SetDeadline(permit.deadline)
		}
		return permit, ok
	default:
		return inboundPermit{}, true
	}
}

// handshakeDeadline is the deadline of the link handshake: the permit's for
// an admitted inbound connection, otherwise the upstream 6 s.
func (c *linkConn) handshakeDeadline() time.Time {
	if !c.preAuth.IsZero() {
		return c.preAuth
	}
	return time.Now().Add(6 * time.Second)
}

// recoveringListener has one accept loop. Close may run concurrently with
// Accept or an outstanding replacement bind.
type recoveringListener struct {
	ctx     context.Context
	cancel  context.CancelFunc
	addr    net.Addr
	open    func() (net.Listener, error)
	log     Logger
	mu      sync.Mutex
	current net.Listener
}

func newRecoveringListener(ctx context.Context, initial net.Listener, open func() (net.Listener, error), log Logger) *recoveringListener {
	ctx, cancel := context.WithCancel(ctx)
	return &recoveringListener{ctx: ctx, cancel: cancel, addr: initial.Addr(), open: open, log: log, current: initial}
}

func (l *links) recoverListener(ctx context.Context, initial net.Listener, u url.URL, protocol linkProtocol) net.Listener {
	if !l.core.authHandshake || (protocol != l.tls && protocol != l.quic) {
		return initial
	}
	// Addr includes the selected port and any IPv6 zone applied at the first
	// bind. A later DNS change must not move an already advertised listener.
	u.Host = initial.Addr().String()
	return newRecoveringListener(ctx, initial, func() (net.Listener, error) {
		return protocol.listen(ctx, &u, "")
	}, l.core.log)
}

func (l *recoveringListener) Addr() net.Addr { return l.addr }

func (l *recoveringListener) Close() error {
	l.cancel()
	return l.dropSocket()
}

func (l *recoveringListener) dropSocket() error {
	l.mu.Lock()
	current := l.current
	l.current = nil
	l.mu.Unlock()
	if current != nil {
		return current.Close()
	}
	return nil
}

func retryAccept(err error) bool {
	var nerr net.Error
	if errors.As(err, &nerr) && nerr.Timeout() {
		return true
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM,
		syscall.EINTR, syscall.ECONNABORTED, syscall.ECONNRESET:
		return true
	default:
		return pendingNetworkError(errno)
	}
}

func (l *recoveringListener) Accept() (net.Conn, error) {
	const minDelay, maxDelay = 25 * time.Millisecond, 5 * time.Second
	delay := minDelay
	var failed, bindFailed bool
	for l.ctx.Err() == nil {
		l.mu.Lock()
		current := l.current
		l.mu.Unlock()
		var err error
		if current == nil {
			current, err = l.open()
			if err == nil {
				l.mu.Lock()
				if l.ctx.Err() != nil {
					l.mu.Unlock()
					_ = current.Close()
					return nil, net.ErrClosed
				}
				l.current = current
				l.mu.Unlock()
			} else if !bindFailed && l.ctx.Err() == nil {
				bindFailed = true
				l.log.Warnf("Cannot rebind listener %s: %v", l.addr, err)
			}
		}
		if err == nil {
			var conn net.Conn
			conn, err = current.Accept()
			if err == nil {
				if failed {
					l.log.Infof("Listener %s accepting connections again", l.addr)
				}
				return conn, nil
			}
			if !retryAccept(err) {
				_ = l.dropSocket()
			}
		}
		if l.ctx.Err() != nil {
			break
		}
		if !failed {
			failed = true
			l.log.Warnf("Listener %s failed, retrying: %v", l.addr, err)
		}
		select {
		case <-l.ctx.Done():
			return nil, net.ErrClosed
		case <-time.After(delay):
			delay = min(2*delay, maxDelay)
		}
	}
	return nil, net.ErrClosed
}
