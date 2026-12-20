package ipv6rwc

import (
	"crypto/ed25519"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// The benchmarks run with address scheme v2, as yggtail does. SetNetwork
// cannot be undone outside package address, so it is set on the first
// benchmark; go test runs every test of the binary before any benchmark.
var benchNetwork sync.Once

func setBenchNetwork() { benchNetwork.Do(func() { address.SetNetwork([3]byte{0xa1, 0xb2, 0xc3}) }) }

// BenchmarkUpdateV2 is the per-packet source lookup of readPC: in scheme v2
// update derives the address and the subnet of the sender's key.
func BenchmarkUpdateV2(b *testing.B) {
	setBenchNetwork()
	var k keyStore
	key := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	b.ReportAllocs()
	for range b.N {
		if info := k.update(key); info == nil {
			b.Fatal("no info")
		}
	}
}

// BenchmarkReadPath sends one 1280-byte IPv6 packet over a loopback link
// between two cores and reads it from the receiver's ReadWriteCloser: the
// whole per-packet budget that the receive path of ipv6rwc is a part of.
func BenchmarkReadPath(b *testing.B) {
	setBenchNetwork()
	newNode := func() (*core.Core, *ReadWriteCloser) {
		cfg := config.GenerateConfig()
		if err := cfg.GenerateSelfSignedCertificate(); err != nil {
			b.Fatal(err)
		}
		c, err := core.New(cfg.Certificate, nil)
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(c.Stop)
		return c, NewReadWriteCloser(c)
	}
	a, ra := newNode()
	bc, rb := newNode()
	listen, _ := url.Parse("tcp://127.0.0.1:0")
	l, err := a.Listen(listen, "")
	if err != nil {
		b.Fatal(err)
	}
	if err := bc.CallPeer(&url.URL{Scheme: "tcp", Host: l.Addr().String()}, ""); err != nil {
		b.Fatal(err)
	}
	ra.SetSourceFilter(func(k ed25519.PublicKey) bool { return k.Equal(bc.PublicKey()) })
	rb.SetKeyResolver(func(addr address.Address) (ed25519.PublicKey, bool) { return a.PublicKey(), addr == ra.Address() })
	rb.SetSubnetResolver(func(address.Subnet) (ed25519.PublicKey, bool) { return nil, false })
	go func() { _, _, _ = bc.ReadFrom(make([]byte, 64)) }()
	packet := make([]byte, 1280)
	packet[0] = 0x60
	src, dst := rb.Address(), ra.Address()
	copy(packet[8:24], src[:])
	copy(packet[24:40], dst[:])
	got := make(chan int, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := ra.Read(buf)
			if err != nil {
				return
			}
			got <- n
		}
	}()
	// Wait for the route; early packets are lost while the path is found.
	deadline := time.Now().Add(10 * time.Second)
	for ready := false; !ready; {
		if _, err := rb.Write(packet); err != nil {
			b.Fatal(err)
		}
		select {
		case <-got:
			ready = true
		case <-time.After(100 * time.Millisecond):
			if time.Now().After(deadline) {
				b.Fatal("no route")
			}
		}
	}
	b.SetBytes(int64(len(packet)))
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := rb.Write(packet); err != nil {
			b.Fatal(err)
		}
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			b.Fatal("packet lost")
		}
	}
}
