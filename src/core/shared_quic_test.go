package core

import (
	"bytes"
	"context"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
)

func TestSharedQUICPort(t *testing.T) {
	newCore := func(shared bool) *Core {
		cfg := config.GenerateConfig()
		if err := cfg.GenerateSelfSignedCertificate(); err != nil {
			t.Fatal(err)
		}
		c, err := New(cfg.Certificate, nil, SharedQUIC(shared))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
		return c
	}
	a, b := newCore(true), newCore(true)
	listen := func(c *Core, host string) *Listener {
		u, _ := url.Parse("quic://" + host + ":0")
		l, err := c.Listen(u, "")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	la, lb := listen(a, "0.0.0.0"), listen(b, "127.0.0.1")
	// A wildcard listener must report the bound socket even when a datagram
	// arrives on a specific interface.
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: la.Addr().(*net.UDPAddr).Port}
	u, _ := url.Parse("quic://" + target.String())
	if err := b.CallPeer(u, ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		peers, outgoing := a.GetPeers(), b.GetPeers()
		if len(peers) == 1 && peers[0].Up && peers[0].Key.Equal(b.PublicKey()) &&
			len(outgoing) == 1 && outgoing[0].Up && outgoing[0].Key.Equal(a.PublicKey()) {
			if peers[0].LocalAddr != la.Addr().String() || outgoing[0].LocalAddr != lb.Addr().String() {
				t.Fatalf("wrong local sockets: %s and %s", peers[0].LocalAddr, outgoing[0].LocalAddr)
			}
			if len(peers[0].LinkID) != 32 || peers[0].LinkID != outgoing[0].LinkID {
				t.Fatalf("QUIC link identifiers differ or are missing: %q and %q", peers[0].LinkID, outgoing[0].LinkID)
			}
			if peers[0].RemoteAddr != lb.Addr().String() {
				t.Fatalf("outgoing source %s != %s", peers[0].RemoteAddr, lb.Addr())
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("QUIC link did not establish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	ta, tb := a.QUICTransports(), b.QUICTransports()
	if len(ta) != 1 || len(tb) != 1 {
		t.Fatal("missing shared transports")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// ReadNonQUICPacket enables demultiplexing on the first call.
	type result struct {
		data []byte
		addr net.Addr
		err  error
	}
	received := make(chan result, 1)
	go func() {
		buf := make([]byte, 128)
		n, addr, err := ta[0].ReadNonQUICPacket(ctx, buf)
		received <- result{buf[:n], addr, err}
	}()
	probe := []byte{0, 'y', 't'}
	for {
		if _, err := tb[0].WriteTo(probe, target); err != nil {
			t.Fatal(err)
		}
		select {
		case r := <-received:
			if r.err != nil || r.addr.String() != lb.Addr().String() || !bytes.Equal(probe, r.data) {
				t.Fatalf("probe source=%v data=%x err=%v", r.addr, r.data, r.err)
			}
			goto done
		case <-time.After(20 * time.Millisecond):
		}
	}
done:
	lb.Cancel()
	if len(b.QUICTransports()) != 0 {
		t.Fatal("closed listen socket still exported")
	}
	ordinary := newCore(false)
	listen(ordinary, "127.0.0.1")
	if len(ordinary.QUICTransports()) != 0 {
		t.Fatal("upstream QUIC unexpectedly in shared mode")
	}
}

func TestSharedQUICAddressFamilies(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	c, err := New(cfg.Certificate, nil, SharedQUIC(true))
	require_NoError(t, err)
	defer c.Stop()
	u, _ := url.Parse("quic://127.0.0.1:0")
	v4, err := c.Listen(u, "")
	require_NoError(t, err)
	if c.links.quic.transportFor(&net.UDPAddr{IP: net.IPv6loopback, Port: 53}) != nil {
		t.Fatal("IPv4 socket selected for IPv6")
	}
	u, _ = url.Parse("quic://[::1]:0")
	v6, err := c.Listen(u, "")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	for _, l := range []*Listener{v4, v6} {
		got := c.links.quic.transportFor(l.Addr().(*net.UDPAddr))
		if got == nil || got.Conn.LocalAddr().String() != l.Addr().String() {
			t.Fatalf("wrong socket for %s", l.Addr())
		}
	}
	if len(c.QUICTransports()) != 2 {
		t.Fatal("missing listener family")
	}
}

func TestQUICLivenessOption(t *testing.T) {
	cfg := config.GenerateConfig()
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		opts []SetupOption
		want QUICLiveness
	}{
		{"default", nil, QUICLiveness{IdleTimeout: time.Minute, KeepAlive: 20 * time.Second}},
		{"shared socket only", []SetupOption{SharedQUIC(true)}, QUICLiveness{IdleTimeout: time.Minute, KeepAlive: 20 * time.Second}},
		{"explicit", []SetupOption{QUICLiveness{IdleTimeout: 4 * time.Second, KeepAlive: time.Second}}, QUICLiveness{IdleTimeout: 4 * time.Second, KeepAlive: time.Second}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(cfg.Certificate, nil, tc.opts...)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Stop)
			got := c.links.quic.quicconfig
			if got.MaxIdleTimeout != tc.want.IdleTimeout || got.KeepAlivePeriod != tc.want.KeepAlive {
				t.Fatalf("QUIC idle timeout %v, keepalive %v; want %+v", got.MaxIdleTimeout, got.KeepAlivePeriod, tc.want)
			}
		})
	}
}
