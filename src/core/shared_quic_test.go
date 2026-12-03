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
	listen := func(c *Core) *Listener {
		u, _ := url.Parse("quic://127.0.0.1:0")
		l, err := c.Listen(u, "")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	la, lb := listen(a), listen(b)
	u, _ := url.Parse("quic://" + la.Addr().String())
	if err := b.CallPeer(u, ""); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		peers := a.GetPeers()
		if len(peers) == 1 && peers[0].Up && peers[0].Key.Equal(b.PublicKey()) {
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
		if _, err := tb[0].WriteTo(probe, la.Addr()); err != nil {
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
	listen(ordinary)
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
