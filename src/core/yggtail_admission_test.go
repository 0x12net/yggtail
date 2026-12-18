package core

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func tcpSource(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1} }

func TestInboundAdmissionSources(t *testing.T) {
	a := newInboundAdmission()
	var permits []inboundPermit
	// One IPv6 /64 is one source, whatever the interface ID and port.
	for i := range maxPendingPerSource {
		p, ok := a.admit(&net.UDPAddr{IP: net.ParseIP("2001:db8:1:2::1"), Port: 1000 + i})
		if !ok {
			t.Fatalf("slot %d of a source refused", i)
		}
		permits = append(permits, p)
	}
	if _, ok := a.admit(tcpSource("2001:db8:1:2:ffff::9")); ok {
		t.Fatal("a /64 took more than its slots")
	}
	if _, ok := a.admit(tcpSource("2001:db8:1:3::1")); !ok {
		t.Fatal("another /64 refused")
	}
	// IPv4 and IPv4-mapped addresses are the same source.
	for range maxPendingPerSource {
		if _, ok := a.admit(tcpSource("192.0.2.1")); !ok {
			t.Fatal("IPv4 source refused")
		}
	}
	if _, ok := a.admit(tcpSource("::ffff:192.0.2.1")); ok {
		t.Fatal("mapped address escaped the IPv4 source limit")
	}
	if p, ok := a.admit(tcpSource("192.0.2.2")); !ok || time.Until(p.deadline) > preAuthTimeout {
		t.Fatal("next IPv4 address refused or deadline beyond preAuthTimeout")
	}
	permits[0].release()
	permits[0].release() // release is idempotent
	if a.inFlight() != 2*maxPendingPerSource+1 {
		t.Fatalf("pending %d", a.inFlight())
	}
	if _, ok := a.admit(tcpSource("2001:db8:1:2::1")); !ok {
		t.Fatal("released slot not reusable")
	}
	// The node-wide limit holds across sources.
	for i := 0; a.inFlight() < maxPendingInbound; i++ {
		if _, ok := a.admit(tcpSource(net.IPv4(198, 51, 100, byte(i)).String())); !ok {
			t.Fatal("refused below the node-wide limit")
		}
	}
	if _, ok := a.admit(tcpSource("203.0.113.1")); ok {
		t.Fatal("admitted beyond the node-wide limit")
	}
}

// Link-local sources are one address on one interface: a LAN host does not
// share its slots or bucket with the other hosts of fe80::/64.
func TestInboundAdmissionLinkLocal(t *testing.T) {
	a := newInboundAdmission()
	ll := func(ip, zone string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1, Zone: zone} }
	for range maxPendingPerSource {
		if _, ok := a.admit(ll("fe80::1", "eth0")); !ok {
			t.Fatal("link-local source refused")
		}
	}
	if _, ok := a.admit(&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 2, Zone: "eth0"}); ok {
		t.Fatal("a link-local address took more than its slots")
	}
	if _, ok := a.admit(ll("fe80::2", "eth0")); !ok {
		t.Fatal("another host of fe80::/64 shares the first host's slots")
	}
	if _, ok := a.admit(ll("fe80::1", "eth1")); !ok {
		t.Fatal("the same address on another interface shares the first one's slots")
	}
	for range maxPendingPerSource {
		if _, ok := a.admit(tcpSource("169.254.1.1")); !ok {
			t.Fatal("IPv4 link-local source refused")
		}
	}
	if _, ok := a.admit(tcpSource("169.254.1.2")); !ok {
		t.Fatal("IPv4 link-local addresses share one source")
	}
}

func TestInboundSourceKey(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		want string
	}{
		{&net.TCPAddr{IP: net.ParseIP("2001:db8:1:2::1"), Zone: "eth0"}, "2001:db8:1:2::/64"},
		{&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1")}, "192.0.2.1/32"},
		{&net.TCPAddr{IP: net.ParseIP("fe80::1:2"), Zone: "eth0"}, "fe80::1:2/128%eth0"},
		{&net.UDPAddr{IP: net.ParseIP("fe80::1:2"), Zone: "3"}, "fe80::1:2/128%3"},
		{tcpSource("169.254.7.8"), "169.254.7.8/32"},
		{&net.UnixAddr{Name: "[fe80::9%wlan0]:1"}, "fe80::9/128%wlan0"},
		{&net.UnixAddr{Name: "sock"}, "invalid Prefix"},
	} {
		k := inboundSourceKey(tc.addr)
		got := k.prefix.String()
		if k.zone != "" {
			got += "%" + k.zone
		}
		if got != tc.want {
			t.Errorf("%v: key %s, want %s", tc.addr, got, tc.want)
		}
	}
}

// NEW_TOKEN tokens vouch for an address only briefly; past quicTokenAge the
// source answers a Retry again.
func TestListenerQUICTokenAge(t *testing.T) {
	server := newAuthCore(t, SharedQUIC(true))
	_, err := server.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	server.links.quic.transportsMu.Lock()
	defer server.links.quic.transportsMu.Unlock()
	if len(server.links.quic.transports) != 1 {
		t.Fatalf("%d transports", len(server.links.quic.transports))
	}
	if age := server.links.quic.transports[0].MaxTokenAge; age != quicTokenAge || age > 5*time.Minute {
		t.Fatalf("MaxTokenAge %v", age)
	}
}

func TestInboundAdmissionRate(t *testing.T) {
	a := newInboundAdmission()
	now := time.Unix(1000, 0)
	a.now = func() time.Time { return now }
	src := tcpSource("192.0.2.1")
	for i := range handshakeBurst {
		p, ok := a.admit(src)
		if !ok {
			t.Fatalf("handshake %d of the burst refused", i)
		}
		p.release()
	}
	if _, ok := a.admit(src); ok {
		t.Fatal("handshake beyond the burst admitted")
	}
	if _, ok := a.admit(tcpSource("192.0.2.2")); !ok {
		t.Fatal("another source refused")
	}
	now = now.Add(time.Second / handshakeRate)
	if p, ok := a.admit(src); !ok {
		t.Fatal("bucket did not refill")
	} else {
		p.release()
	}
	if _, ok := a.admit(src); ok {
		t.Fatal("refill exceeded the rate")
	}
}

func TestInboundAdmissionTableBound(t *testing.T) {
	a := newInboundAdmission()
	now := time.Unix(1000, 0)
	a.now = func() time.Time { return now }
	for i := range maxInboundSources {
		p, ok := a.admit(tcpSource(net.IPv4(10, byte(i>>16), byte(i>>8), byte(i)).String()))
		if !ok {
			t.Fatal("refused while filling the table")
		}
		p.release()
	}
	// Sources past the bound share one bucket until idle entries are pruned.
	for i := range handshakeBurst {
		p, ok := a.admit(tcpSource(net.IPv4(172, 16, 0, byte(i)).String()))
		if !ok {
			t.Fatal("overflow source refused within the shared burst")
		}
		p.release()
	}
	if _, ok := a.admit(tcpSource("172.16.1.1")); ok {
		t.Fatal("overflow sources got more than one bucket")
	}
	if len(a.sources) > maxInboundSources {
		t.Fatalf("table grew to %d", len(a.sources))
	}
	now = now.Add(handshakeBurst * time.Second / handshakeRate)
	if _, ok := a.admit(tcpSource("172.16.1.1")); !ok {
		t.Fatal("idle sources were not pruned")
	}
	if _, ok := a.sources[inboundSourceKey(tcpSource("172.16.1.1"))]; !ok {
		t.Fatal("new source not tracked after pruning")
	}
}

// Idle TCP connections of one source leave the node's other slots to others.
func TestListenerAdmissionPerSource(t *testing.T) {
	server, client := newAuthCore(t), newAuthCore(t)
	ln, err := server.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	for range maxPendingPerSource {
		c, err := dialer.Dial("tcp4", ln.Addr().String())
		require_NoError(t, err)
		defer c.Close()
	}
	waitListener(t, func() bool { return server.links.admission.inFlight() == maxPendingPerSource })
	over, err := dialer.Dial("tcp4", ln.Addr().String())
	require_NoError(t, err)
	defer over.Close()
	require_NoError(t, over.SetReadDeadline(time.Now().Add(2*time.Second)))
	var b [1]byte
	_, err = over.Read(b[:])
	var timeout net.Error
	if err == nil || (errors.As(err, &timeout) && timeout.Timeout()) {
		t.Fatalf("source admitted beyond its slots: %v", err)
	}
	require_NoError(t, client.CallPeer(&url.URL{Scheme: "tls", Host: ln.Addr().String()}, ""))
	waitListener(t, func() bool { return authenticatedLinks(server, client.PublicKey(), true) == 1 })
}

// droppingConn stands for a spoofed source: it sends Initials but never sees
// an answer. It records whether the server answered with a Retry.
type droppingConn struct {
	net.PacketConn
	retry atomic.Bool
}

func (c *droppingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(b)
		if err != nil {
			return n, addr, err
		}
		// QUIC v1 long header, packet type Retry (RFC 9000, section 17.2.5).
		if n > 0 && b[0]&0xf0 == 0xf0 {
			c.retry.Store(true)
		}
	}
}

// An Initial from an address that cannot receive our packets takes no slot.
func TestListenerAdmissionUnvalidatedQUIC(t *testing.T) {
	server, client := newAuthCore(t, SharedQUIC(true)), newAuthCore(t)
	ln, err := server.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require_NoError(t, err)
	spoofed := &droppingConn{PacketConn: udp}
	tr := &quic.Transport{Conn: spoofed}
	defer tr.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 1500*time.Millisecond)
	defer cancel()
	errc := make(chan error, 1)
	go func() {
		_, err := tr.Dial(ctx, ln.Addr().(*net.UDPAddr), client.links.quic.tlsconfig.Clone(), &quic.Config{})
		errc <- err
	}()
	waitListener(t, spoofed.retry.Load)
	for ctx.Err() == nil {
		if n := server.links.admission.inFlight(); n != 0 {
			t.Fatalf("unvalidated Initial holds %d slots", n)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := <-errc; err == nil {
		t.Fatal("handshake completed without answers")
	}
}

func testMetadata(t *testing.T, c *Core) []byte {
	t.Helper()
	own := c.baseMetadata()
	own.publicKey = c.PublicKey()
	own.nonce = make([]byte, linkNonceSize)
	_, _ = rand.Read(own.nonce)
	wire, err := own.encode(c.secret, nil)
	require_NoError(t, err)
	return wire
}

// One deadline from admission covers the TLS or QUIC handshake, the metadata
// and the proof: a client that is slow in each phase is cut off by it.
func TestListenerAdmissionDeadline(t *testing.T) {
	const timeout, slow = time.Second, 400 * time.Millisecond
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server, client := newAuthCore(t), newAuthCore(t)
			server.links.admission.timeout = timeout
			ln, err := server.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			start := time.Now()
			var conn net.Conn
			if scheme == "tls" {
				raw, err := net.Dial("tcp4", ln.Addr().String())
				require_NoError(t, err)
				time.Sleep(slow)
				tc := tls.Client(raw, client.links.tls.config.Clone())
				require_NoError(t, tc.Handshake())
				conn = tc
			} else {
				conn, err = rawDial(client, &url.URL{Scheme: scheme, Host: ln.Addr().String()})
				require_NoError(t, err)
			}
			defer conn.Close()
			time.Sleep(slow)
			_, err = conn.Write(testMetadata(t, client))
			require_NoError(t, err)
			// Read the server's metadata, then wait for a proof that never comes.
			require_NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, err = io.Copy(io.Discard, conn)
			elapsed := time.Since(start)
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				t.Fatal("server kept the unauthenticated connection open")
			}
			if elapsed > timeout+500*time.Millisecond {
				t.Fatalf("pre-authentication lasted %v, deadline %v", elapsed, timeout)
			}
			waitListener(t, func() bool { return server.links.admission.inFlight() == 0 })
		})
	}
}

// A push handler that extends its own deadline still ends at the admission
// deadline.
func TestListenerAdmissionPushDeadline(t *testing.T) {
	const timeout = time.Second
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server := newAuthCore(t, ManifestPush(true))
			server.links.admission.timeout = timeout
			done := make(chan time.Duration, 1)
			start := time.Now()
			server.SetManifestPushHandler(func(c net.Conn, _ net.Addr) {
				_ = c.SetDeadline(time.Now().Add(time.Minute))
				_, _ = io.Copy(io.Discard, c)
				done <- time.Since(start)
			})
			ln, err := server.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			u := &url.URL{Scheme: scheme, Host: ln.Addr().String()}
			// The client waits for a verdict the handler never writes.
			go func() { _, _ = DialManifestPush(t.Context(), u, server.PublicKey(), nil) }()
			select {
			case d := <-done:
				if d > timeout+500*time.Millisecond {
					t.Fatalf("push lasted %v, deadline %v", d, timeout)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("push handler outlived the admission deadline")
			}
			waitListener(t, func() bool { return server.links.admission.inFlight() == 0 })
		})
	}
}
