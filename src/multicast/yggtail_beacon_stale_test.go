package multicast

import (
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gologme/log"
	"golang.org/x/net/ipv6"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// beaconHarness runs listen on a link-local socket and returns a function
// that sends beacons to it from a member's address.
func beaconHarness(t *testing.T) func(port uint16, key ed25519.PublicKey) {
	t.Helper()
	local := linkLocalBeaconAddr(t)
	cfg := config.GenerateConfig()
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	logger.SetCallDepth(2)
	node, err := core.New(cfg.Certificate, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(node.Stop)
	socket, err := net.ListenUDP("udp6", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		t.Fatal(err)
	}
	beaconAddr := socket.LocalAddr().(*net.UDPAddr)
	decode := func(bs []byte) (uint16, ed25519.PublicKey, bool) {
		if len(bs) != 2+ed25519.PublicKeySize {
			return 0, nil, false
		}
		return binary.BigEndian.Uint16(bs[:2]), ed25519.PublicKey(bs[2:]), true
	}
	m := &Multicast{core: node, log: logger, _listeners: map[string]*listenerInfo{},
		_interfaces: map[string]*interfaceInfo{local.Zone: {listen: true}}, _local: map[string]bool{}}
	m.config.codec = &BeaconCodec{Encode: func(uint16) [][]byte { return nil }, Decode: decode}
	m.config._groupAddr = GroupAddress("[ff02::114]:9001")
	m.config._interfaces = map[MulticastInterface]struct{}{}
	m.sock = ipv6.NewPacketConn(socket)
	m.running.Store(true)
	done := make(chan struct{})
	go func() { defer close(done); m.listen() }()
	t.Cleanup(func() { m.running.Store(false); _ = socket.Close(); <-done })
	sender, err := net.ListenUDP("udp6", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sender.Close() })
	beacon := func(port uint16, key ed25519.PublicKey) {
		bs := binary.BigEndian.AppendUint16(nil, port)
		_, _ = sender.WriteTo(append(bs, key...), beaconAddr)
	}
	return beacon
}

// A stale beacon with the member's key and a dead port, repeated from the
// member's address, does not hold the member's slot: the member's real port
// is still dialed (D-18).
func TestStaleBeaconKeepsMemberSlot(t *testing.T) {
	beacon := beaconHarness(t)
	memberPort, memberCalls := countingListener(t)
	old, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	stalePort := uint16(old.Addr().(*net.TCPAddr).Port)
	_ = old.Close() // nothing listens at the member's old port any more
	memberKey, _, _ := ed25519.GenerateKey(nil)

	// 20 stale beacons per second from the member's address; the stale one
	// comes first, then the member beacons its current port once a second.
	stop := time.Now().Add(3 * time.Second)
	for i := 0; time.Now().Before(stop) && memberCalls.Load() == 0; i++ {
		beacon(stalePort, memberKey)
		if i%20 == 2 {
			beacon(memberPort, memberKey)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if memberCalls.Load() == 0 {
		t.Fatal("the stale beacon held the member's slot: the real port was never dialed")
	}
}

// A beacon for a URL whose dial is pending (a listener that never answers
// the handshake) gets no new admission while its slot lasts, however often it
// repeats, and the dialer's "already configured" does not free the slot.
func TestBeaconPendingDialKeepsSlot(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	dial, ok := d.admit(now, "fe80::1%eth0", beaconKey(1), 1000)
	if !ok {
		t.Fatal("no slot")
	}
	d.refund(dial) // CallPeer said ErrLinkAlreadyConfigured
	for range 50 {
		if _, ok := d.admit(now.Add(time.Second), "fe80::1%eth0", beaconKey(1), 1000); ok {
			t.Fatal("a repeat of a pending dial was admitted")
		}
	}
}

// A beacon whose dial is in progress (a listener that accepts and never
// handshakes) is dialed once per slot period, however often it repeats: the
// slot drops the repeats (the callFailed branch has its own unit test).
func TestBeaconRepeatDialsOncePerSlot(t *testing.T) {
	beacon := beaconHarness(t)
	listener, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepts atomic.Int32
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		for _, c := range held {
			_ = c.Close()
		}
		mu.Unlock()
	})
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	key, _, _ := ed25519.GenerateKey(nil)
	for range 40 {
		beacon(port, key)
		time.Sleep(50 * time.Millisecond)
	}
	if n := accepts.Load(); n != 1 {
		t.Fatalf("%d dials in 2 s of repeated beacons, want 1", n)
	}
}
