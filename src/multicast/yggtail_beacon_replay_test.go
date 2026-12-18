package multicast

import (
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gologme/log"
	"golang.org/x/net/ipv6"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// knownDefect skips a test that demonstrates a reported defect. The test
// asserts the desired behavior, so it fails while the defect is open. Run it
// with YGGTAIL_KNOWN_DEFECTS=1 to see the failure.
func knownDefect(t *testing.T, text string) {
	t.Helper()
	if os.Getenv("YGGTAIL_KNOWN_DEFECTS") != "1" {
		t.Skip("known defect, " + text)
	}
}

// linkLocalBeaconAddr returns a link-local address of an interface that can
// send to itself, which lets the test observe the receive path with a real
// source address and zone.
func linkLocalBeaconAddr(t *testing.T) *net.UDPAddr {
	t.Helper()
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			prefix, ok := addr.(*net.IPNet)
			if !ok || !prefix.IP.IsLinkLocalUnicast() {
				continue
			}
			local := &net.UDPAddr{IP: prefix.IP, Zone: iface.Name}
			probe, err := net.ListenUDP("udp6", local)
			if err != nil {
				continue
			}
			_ = probe.Close()
			return local
		}
	}
	t.Skip("no usable link-local address on this host")
	return nil
}

// countingListener accepts connections and counts them, standing in for the
// host a beacon points the node at.
func countingListener(t *testing.T) (uint16, *atomic.Uint64) {
	t.Helper()
	listener, err := net.Listen("tcp6", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var calls atomic.Uint64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			calls.Add(1)
			_ = conn.Close()
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port), &calls
}

// A beacon carries the sender key, but the node limits dials per source
// address alone. One replayed beacon from a member's address therefore takes
// that member's ten second slot, and the node never dials the member itself.
func TestBeaconReplayKeepsMemberSlot(t *testing.T) {
	knownDefect(t, "S-09: the beacon dial limiter is keyed by the source address alone, so a replay from a member's address consumes that member's slot")
	local := linkLocalBeaconAddr(t)
	cfg := config.GenerateConfig()
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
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
	// A beacon is the advertised port followed by the sender key.
	decode := func(bs []byte) (uint16, ed25519.PublicKey, bool) {
		if len(bs) != 2+ed25519.PublicKeySize {
			return 0, nil, false
		}
		return binary.BigEndian.Uint16(bs[:2]), ed25519.PublicKey(bs[2:]), true
	}
	m := &Multicast{
		core:        node,
		log:         logger,
		_listeners:  map[string]*listenerInfo{},
		_interfaces: map[string]*interfaceInfo{local.Zone: {listen: true}},
		_local:      map[string]bool{},
	}
	m.config.codec = &BeaconCodec{Encode: func(uint16) [][]byte { return nil }, Decode: decode}
	m.config._groupAddr = GroupAddress("[ff02::114]:9001")
	m.config._interfaces = map[MulticastInterface]struct{}{}
	m.sock = ipv6.NewPacketConn(socket)
	m.running.Store(true)
	done := make(chan struct{})
	go func() { defer close(done); m.listen() }()
	t.Cleanup(func() {
		m.running.Store(false)
		_ = socket.Close()
		<-done
	})
	sender, err := net.ListenUDP("udp6", &net.UDPAddr{IP: local.IP, Zone: local.Zone})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	beacon := func(port uint16, key ed25519.PublicKey) {
		t.Helper()
		bs := binary.BigEndian.AppendUint16(nil, port)
		if _, err := sender.WriteTo(append(bs, key...), beaconAddr); err != nil {
			t.Fatal(err)
		}
	}
	replayPort, replayCalls := countingListener(t)
	memberPort, memberCalls := countingListener(t)
	replayKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	memberKey, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	// A stranger replays a captured beacon from this source address. The node
	// spends a dial on it, which is accepted by design.
	start := time.Now()
	beacon(replayPort, replayKey)
	for replayCalls.Load() == 0 {
		if time.Since(start) > 10*time.Second {
			t.Fatal("the node did not dial the replayed beacon")
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Logf("the replayed beacon cost one dial after %v", time.Since(start))
	// The member at this address now beacons its own key and port.
	beacon(memberPort, memberKey)
	for deadline := time.Now().Add(3 * time.Second); memberCalls.Load() == 0; {
		if time.Now().After(deadline) {
			t.Error("the replay consumed the member's slot: the member was never dialed")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
}
