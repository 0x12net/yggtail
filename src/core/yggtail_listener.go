package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

// Pending handshakes and manifest pushes share a budget across a node's
// encrypted listeners, including multicast listeners. Established links have
// their own per-key limit.
const maxPendingInbound = 32

func (l *links) reserveInbound() func() {
	select {
	case l.pending <- struct{}{}:
		return sync.OnceFunc(func() { <-l.pending })
	default:
		return nil
	}
}

type quicAdmissionKey struct{}

type quicAdmission struct {
	release func()
	stop    func() bool
}

// quic-go calls ConnContext before allocating an incoming connection. Until
// Accept succeeds, quic-go owns cleanup on TLS failure or connection close.
func (l *links) admitQUIC(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
	release := l.reserveInbound()
	if release == nil {
		return nil, errors.New("inbound handshake limit reached")
	}
	permit := &quicAdmission{release, context.AfterFunc(ctx, release)}
	return context.WithValue(ctx, quicAdmissionKey{}, permit), nil
}

func (l *linkQUIC) acceptInboundQUIC(ctx context.Context, qc *quic.Conn, local net.Addr, ch chan *linkQUICStream) {
	var release func()
	if l.core.authHandshake {
		permit := qc.Context().Value(quicAdmissionKey{}).(*quicAdmission)
		if !permit.stop() {
			// The connection closed before Accept could take ownership.
			_ = qc.CloseWithError(1, "connection closed")
			return
		}
		release = permit.release
	}
	go l.waitForStream(ctx, qc, local, ch, release)
}

func (l *linkQUIC) waitForStream(ctx context.Context, qc *quic.Conn, local net.Addr, ch chan *linkQUICStream, release func()) {
	defer func() {
		if release != nil {
			release()
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	qs, err := qc.AcceptStream(ctx)
	if err != nil {
		_ = qc.CloseWithError(1, fmt.Sprintf("stream error: %s", err))
		return
	}
	stream := newLinkQUICStream(qc, qs, local)
	stream.release = release               // yggtail: carry the permit across stream handoff.
	if l.core.divertManifestPush(stream) { // yggtail: a manifest push never becomes a link.
		return
	}
	select {
	case ch <- stream:
		release = nil // receiver owns the permit
	case <-ctx.Done():
		_ = qc.CloseWithError(1, "stream not created")
	}
}

func (l *links) inboundSlot(conn net.Conn) (func(), bool) {
	if !l.core.authHandshake {
		return nil, true
	}
	switch c := conn.(type) {
	case *linkQUICStream:
		return c.release, c.release != nil
	case *tls.Conn:
		release := l.reserveInbound()
		return release, release != nil
	default:
		return nil, true
	}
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
