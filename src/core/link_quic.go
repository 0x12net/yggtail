package core

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sync"

	"github.com/Arceliar/phony"
	"github.com/quic-go/quic-go"
)

type linkQUIC struct {
	phony.Inbox
	*links
	tlsconfig    *tls.Config
	quicconfig   *quic.Config
	transportsMu sync.RWMutex // yggtail: listeners can appear and disappear independently.
	transports   []*quic.Transport
}

type linkQUICStream struct {
	*quic.Conn
	*quic.Stream
	permit     inboundPermit // yggtail: transfer the pending slot to the link handler.
	linkID     string
	socketAddr string // Bound UDP socket, including wildcard binds.
}

// The exporter binds the identifier to this handshake on both sides of a NAT.
func newLinkQUICStream(conn *quic.Conn, stream *quic.Stream, local net.Addr) *linkQUICStream {
	state := conn.ConnectionState().TLS
	id, err := state.ExportKeyingMaterial("EXPORTER-yggtail-observed-link-v1", nil, 16)
	s := &linkQUICStream{Conn: conn, Stream: stream, socketAddr: local.String()}
	if err == nil {
		s.linkID = hex.EncodeToString(id)
	}
	return s
}

func (s *linkQUICStream) Close() error {
	// CloseWithError is implemented on *quic.Conn and not *quic.Stream
	return s.CloseWithError(0, "link closed")
}

type linkQUICListener struct {
	*quic.Listener
	ch      <-chan *linkQUICStream
	done    <-chan struct{} // yggtail: release Accept when a listener stops.
	once    sync.Once
	cleanup func()
}

func (l *linkQUICListener) Accept() (net.Conn, error) {
	select {
	case qs := <-l.ch:
		return qs, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *linkQUICListener) Close() error {
	// yggtail: close the packet socket after the listener releases its transport.
	var err error
	l.once.Do(func() {
		err = l.Listener.Close()
		if l.cleanup != nil {
			l.cleanup()
		}
	})
	return err
}

func (l *links) newLinkQUIC() *linkQUIC {
	lt := &linkQUIC{
		links:     l,
		tlsconfig: l.core.config.tls.Clone(),
		quicconfig: &quic.Config{
			MaxIdleTimeout:        l.core.config.quicLiveness.IdleTimeout,
			KeepAlivePeriod:       l.core.config.quicLiveness.KeepAlive,
			TokenStore:            quic.NewLRUTokenStore(255, 255),
			MaxIncomingStreams:    1,
			MaxIncomingUniStreams: -1,
		},
	}
	if l.core.authHandshake { // yggtail: the QUIC handshake ends within preAuthTimeout.
		lt.quicconfig.HandshakeIdleTimeout = preAuthTimeout / 2
	}
	return lt
}

func (l *linkQUIC) dial(ctx context.Context, url *url.URL, info linkInfo, options linkOptions) (net.Conn, error) {
	tlsconfig := l.tlsconfig.Clone()
	return l.findSuitableIP(url, info.sintf, func(hostname string, ip net.IP, port int) (net.Conn, error) { // yggtail: pass the dial interface
		tlsconfig.ServerName = hostname
		if !l.core.authHandshake && !l.core.manifestPush { // yggtail: retain the overlay TLS minimum.
			tlsconfig.MinVersion = tls.VersionTLS12
		}
		tlsconfig.MaxVersion = tls.VersionTLS13
		if sni := options.tlsSNI; sni != "" {
			tlsconfig.ServerName = sni
		}
		if options.pushKey != nil { // yggtail: the server must prove the key before anything is sent.
			setPushClient(tlsconfig, options.pushKey, l.core.identity.Suite())
		}
		hostport := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
		// yggtail: send from the same mapped port that accepts incoming connections.
		var qc *quic.Conn
		var err error
		target := &net.UDPAddr{IP: ip, Port: port}
		transport := l.transportFor(target)
		if transport != nil {
			qc, err = transport.Dial(ctx, target, tlsconfig, l.quicconfig)
		} else {
			qc, err = quic.DialAddr(ctx, hostport, tlsconfig, l.quicconfig)
		}
		if err != nil {
			return nil, err
		}
		qs, err := qc.OpenStreamSync(ctx)
		if err != nil {
			_ = qc.CloseWithError(1, "stream error")
			return nil, err
		}
		local := qc.LocalAddr()
		if transport != nil {
			local = transport.Conn.LocalAddr()
		}
		return newLinkQUICStream(qc, qs, local), nil
	})
}

func (l *linkQUIC) listen(ctx context.Context, url *url.URL, _ string) (net.Listener, error) {
	// yggtail: shared transports own the UDPConn for the entire listener lifetime.
	var ql *quic.Listener
	var cleanup func()
	var err error
	if l.core.sharedQUIC || l.core.authHandshake { // yggtail: reserve before QUIC TLS.
		ql, cleanup, err = l.transportListener(url.Host)
	} else {
		ql, err = quic.ListenAddr(url.Host, l.tlsconfig, l.quicconfig)
	}
	if err != nil {
		return nil, err
	}
	ch := make(chan *linkQUICStream)
	done := make(chan struct{})
	lql := &linkQUICListener{
		done: done, cleanup: cleanup,
		Listener: ql,
		ch:       ch,
	}
	go func() {
		defer close(done)
		for {
			qc, err := ql.Accept(ctx)
			if err != nil {
				return
			}
			l.acceptInboundQUIC(ctx, qc, ql.Addr(), ch) // yggtail: limit pending QUIC work.
		}
	}()
	return lql, nil
}

// QUICTransports returns a snapshot of the active shared transports.
// yggtail: NAT discovery uses the same sockets as encrypted QUIC links.
func (c *Core) QUICTransports() []*quic.Transport {
	l := c.links.quic
	l.transportsMu.RLock()
	defer l.transportsMu.RUnlock()
	return slices.Clone(l.transports)
}

func (l *linkQUIC) transportListener(host string) (*quic.Listener, func(), error) {
	addr, err := net.ResolveUDPAddr("udp", host)
	if err != nil {
		return nil, nil, err
	}
	family := "udp"
	if addr.IP.To4() != nil {
		family = "udp4"
	} else if !addr.IP.IsUnspecified() {
		family = "udp6"
	}
	conn, err := net.ListenUDP(family, addr)
	if err != nil {
		return nil, nil, err
	}
	t := &quic.Transport{Conn: conn}
	if l.core.authHandshake { // yggtail: validate sources, then cap QUIC handshakes.
		t.VerifySourceAddress = verifyQUICSource
		t.MaxTokenAge = quicTokenAge
		t.ConnContext = l.admitQUIC
	}
	ql, err := t.Listen(l.tlsconfig, l.quicconfig)
	if err != nil {
		_ = t.Close()
		_ = conn.Close()
		return nil, nil, err
	}
	if l.core.sharedQUIC {
		l.transportsMu.Lock()
		l.transports = append(l.transports, t)
		l.transportsMu.Unlock()
	}
	cleanup := func() {
		l.transportsMu.Lock()
		l.transports = slices.DeleteFunc(l.transports, func(other *quic.Transport) bool { return other == t })
		l.transportsMu.Unlock()
		_ = t.Close()
		_ = conn.Close()
	}
	return ql, cleanup, nil
}

func (l *linkQUIC) transportFor(to *net.UDPAddr) *quic.Transport {
	if !l.core.sharedQUIC {
		return nil
	}
	active := l.core.QUICTransports()
	var fallback, wildcard *quic.Transport
	for _, t := range active {
		ip := t.Conn.LocalAddr().(*net.UDPAddr).IP
		if ip.IsUnspecified() && (ip.To4() == nil || to.IP.To4() != nil) {
			wildcard = t
			continue
		}
		if (ip.To4() == nil) == (to.IP.To4() == nil) && fallback == nil {
			fallback = t
		}
	}
	if len(active) > 1 && fallback != nil {
		// UDP connect only consults the kernel route; it sends no datagram.
		if route, err := net.DialUDP("udp", nil, to); err == nil {
			src := route.LocalAddr().(*net.UDPAddr).IP
			_ = route.Close()
			for _, t := range active {
				if t.Conn.LocalAddr().(*net.UDPAddr).IP.Equal(src) {
					return t
				}
			}
		}
	}
	if wildcard != nil {
		return wildcard
	}
	return fallback
}
