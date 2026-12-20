package ipv6rwc

import (
	"bytes"
	"crypto/ed25519"
	"net/url"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	iwt "github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// writePC indexed bs[0] before checking len(bs), so an empty buffer
// reaching it (via the mobile Send/SendBuffer API or a zero-byte TUN
// read) panicked with index out of range. Reject empty input cleanly.
func TestWritePCRejectsEmptyPacket(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("writePC must not panic on empty input, got: %v", r)
		}
	}()
	var k keyStore
	if _, err := k.writePC(nil); err == nil {
		t.Fatalf("expected an error for nil input, got nil")
	}
	if _, err := k.writePC([]byte{}); err == nil {
		t.Fatalf("expected an error for zero-length input, got nil")
	}
}

// Buffers shorter than the minimum IPv6 header (40 bytes) but non-empty
// must still be rejected without panicking.
func TestWritePCRejectsTruncatedPacket(t *testing.T) {
	var k keyStore
	for _, tc := range []struct {
		name string
		buf  []byte
	}{
		{name: "single byte ipv6 marker", buf: []byte{0x60}},
		{name: "ten bytes ipv6 marker", buf: append([]byte{0x60}, make([]byte, 9)...)},
		{name: "thirty-nine bytes ipv6 marker", buf: append([]byte{0x60}, make([]byte, 38)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("writePC must not panic on truncated input, got: %v", r)
				}
			}()
			if _, err := k.writePC(tc.buf); err == nil {
				t.Fatalf("expected an error for truncated input, got nil")
			}
		})
	}
}

// Non-IPv6 packets (e.g. IPv4) must report "not an IPv6 packet" rather
// than the length-based error, regardless of whether they meet the IPv6
// 40-byte minimum.
func TestWritePCReportsIPv4AsNonIPv6(t *testing.T) {
	var k keyStore
	for _, tc := range []struct {
		name string
		buf  []byte
	}{
		{name: "ipv4 short", buf: []byte{0x45, 0, 0, 20}},
		{name: "ipv4 padded to 40", buf: append([]byte{0x45, 0, 0, 60}, make([]byte, 36)...)},
		{name: "ipv4 padded to 64", buf: append([]byte{0x45, 0, 0, 60}, make([]byte, 60)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := k.writePC(tc.buf)
			if err == nil || err.Error() != "not an IPv6 packet" {
				t.Fatalf("expected \"not an IPv6 packet\" error, got: %v", err)
			}
		})
	}
}

// yggtail: traffic admitted by the transport still needs manifest authorization at the TUN.
func TestManifestPacketPolicy(t *testing.T) {
	newNode := func() (*core.Core, *ReadWriteCloser) {
		cfg := config.GenerateConfig()
		if err := cfg.GenerateSelfSignedCertificate(); err != nil {
			t.Fatal(err)
		}
		c, err := core.New(cfg.Certificate, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
		return c, NewReadWriteCloser(c)
	}
	a, ra := newNode()
	b, rb := newNode()
	listen, err := url.Parse("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := a.Listen(listen, "")
	if err != nil {
		t.Fatal(err)
	}
	peer := &url.URL{Scheme: listen.Scheme, Host: l.Addr().String()}
	if err := b.CallPeer(peer, ""); err != nil {
		t.Fatal(err)
	}

	dropped := make(chan bool, 1)
	ra.SetSourceFilter(func(key ed25519.PublicKey) bool {
		select {
		case dropped <- key.Equal(b.PublicKey()):
		default:
		}
		return false
	})
	go func() { _, _, _ = b.ReadFrom(make([]byte, 64)) }()
	received := make(chan []byte, 16)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			p := make([]byte, 64)
			n, err := ra.Read(p)
			if err != nil {
				return
			}
			select {
			case received <- p[:n]:
			case <-stop:
				return
			}
		}
	}()
	rb.SetKeyResolver(func(addr address.Address) (ed25519.PublicKey, bool) { return a.PublicKey(), addr == ra.Address() })
	rb.SetSubnetResolver(func(net address.Subnet) (ed25519.PublicKey, bool) { return a.PublicKey(), net == ra.Subnet() })
	packet := make([]byte, 41)
	packet[0] = 0x60
	copy(packet[8:24], b.Address())
	copy(packet[24:40], a.Address())
	packet[40] = 1
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
loop:
	for {
		select {
		case <-tick.C:
			if _, err := rb.Write(packet); err != nil {
				t.Fatal(err)
			}
		case ok := <-dropped:
			if !ok {
				t.Fatal("incorrect source key")
			}
			break loop
		case <-deadline:
			t.Fatal("source filter not reached")
		}
	}
	ra.SetSourceFilter(func(k ed25519.PublicKey) bool { return k.Equal(b.PublicKey()) })
	net := ra.Subnet()
	copy(packet[24:32], net[:])
	packet[40] = 2
	if _, err := rb.Write(packet); err != nil {
		t.Fatal(err)
	}
	// Probes sent during the deny phase may still be in flight; they carry
	// payload 1 and are now admitted too, so skip them.
	timeout := time.After(3 * time.Second)
	for {
		select {
		case got := <-received:
			if len(got) == len(packet) && got[40] == 1 {
				continue
			}
			if !bytes.Equal(got, packet) {
				t.Fatalf("unexpected packet delivered: %x", got)
			}
			return
		case <-timeout:
			t.Fatal("authorized subnet packet was not delivered")
		}
	}
}

// yggtail: unknown addresses and subnets never fall back to upstream key lookups.
func TestManifestResolverMiss(t *testing.T) {
	var rwc ReadWriteCloser
	rwc.SetKeyResolver(func(address.Address) (ed25519.PublicKey, bool) { return nil, false })
	rwc.SetSubnetResolver(func(address.Subnet) (ed25519.PublicKey, bool) { return nil, false })
	rwc.sendToAddress(address.Address{}, nil)
	rwc.sendToSubnet(address.Subnet{}, nil)
}

// yggtail: an oversized packet gets a packet-too-big only after the address
// checks, so a member cannot aim the ICMP at a source it does not own (D-22).
func TestPacketTooBigAfterAddressChecks(t *testing.T) {
	newCore := func() *core.Core {
		cfg := config.GenerateConfig()
		if err := cfg.GenerateSelfSignedCertificate(); err != nil {
			t.Fatal(err)
		}
		c, err := core.New(cfg.Certificate, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
		return c
	}
	a, b := newCore(), newCore()
	ra := NewReadWriteCloser(a)
	listen, err := url.Parse("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := a.Listen(listen, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CallPeer(&url.URL{Scheme: listen.Scheme, Host: l.Addr().String()}, ""); err != nil {
		t.Fatal(err)
	}
	// Every ICMP the node writes goes to b, whatever its destination, so a
	// packet-too-big aimed at another member is observable.
	ra.SetSourceFilter(func(k ed25519.PublicKey) bool { return k.Equal(b.PublicKey()) })
	ra.SetKeyResolver(func(address.Address) (ed25519.PublicKey, bool) { return b.PublicKey(), true })
	ra.SetSubnetResolver(func(address.Subnet) (ed25519.PublicKey, bool) { return b.PublicKey(), true })

	delivered := make(chan []byte, 16)
	icmpTo := make(chan []byte, 16)
	go func() {
		for {
			p := make([]byte, 2048)
			n, err := ra.Read(p)
			if err != nil {
				return
			}
			delivered <- p[:n]
		}
	}()
	go func() {
		for {
			p := make([]byte, 2048)
			n, _, err := b.ReadFrom(p)
			if err != nil {
				return
			}
			if n >= 41 && p[6] == 58 && p[40] == 2 { // ICMPv6 packet-too-big
				icmpTo <- append([]byte(nil), p[24:40]...)
			}
		}
	}()

	packet := func(src []byte, size int, mark byte) []byte {
		p := make([]byte, size)
		p[0] = 0x60
		copy(p[8:24], src)
		copy(p[24:40], a.Address())
		p[size-1] = mark
		return p
	}
	other := newCore()
	oversized := 1400 // above the default MTU of 1280

	// The sender's own source: the node answers with a packet-too-big.
	deadline := time.After(10 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
own:
	for {
		select {
		case <-tick.C:
			if _, err := b.WriteTo(packet(b.Address(), oversized, 1), iwt.Addr(a.PublicKey())); err != nil {
				t.Fatal(err)
			}
		case dst := <-icmpTo:
			if !bytes.Equal(dst, b.Address()) {
				t.Fatalf("packet-too-big to %x, want the sender %x", dst, b.Address())
			}
			break own
		case <-deadline:
			t.Fatal("no packet-too-big for the sender's own source")
		}
	}

	// Another member's source: nothing is written. A small packet with the
	// sender's source follows, so its delivery shows the oversized one was
	// processed first.
	if _, err := b.WriteTo(packet(other.Address(), oversized, 2), iwt.Addr(a.PublicKey())); err != nil {
		t.Fatal(err)
	}
	marker := packet(b.Address(), 41, 3)
	if _, err := b.WriteTo(marker, iwt.Addr(a.PublicKey())); err != nil {
		t.Fatal(err)
	}
	deadline = time.After(5 * time.Second)
	for waiting := true; waiting; {
		select {
		case got := <-delivered:
			if bytes.Equal(got, marker) {
				waiting = false
			}
		case <-deadline:
			t.Fatal("marker packet was not delivered")
		}
	}
	// Drain packet-too-big answers to the earlier probes still in flight;
	// any for another destination is the defect.
	settle := time.After(500 * time.Millisecond)
	for {
		select {
		case dst := <-icmpTo:
			if !bytes.Equal(dst, b.Address()) {
				t.Fatalf("packet-too-big sent to %x for a source the sender does not own", dst)
			}
		case <-settle:
			return
		}
	}
}
