package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/gologme/log"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
)

// GetLoggerWithPrefix creates a new logger instance with prefix.
// If verbose is set to true, three log levels are enabled: "info", "warn", "error".
func GetLoggerWithPrefix(prefix string, verbose bool) *log.Logger {
	l := log.New(os.Stderr, prefix, log.Flags())
	if !verbose {
		return l
	}
	l.EnableLevel("info")
	l.EnableLevel("warn")
	l.EnableLevel("error")
	return l
}

func require_NoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func require_Error(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error")
	}
}

func require_Equal[T comparable](t *testing.T, a, b T) {
	t.Helper()
	if a != b {
		t.Fatalf("%v != %v", a, b)
	}
}

func require_True(t *testing.T, a bool) {
	t.Helper()
	if !a {
		t.Fatal("expected true")
	}
}

// CreateAndConnectTwo creates two nodes. nodeB connects to nodeA.
// Verbosity flag is passed to logger.
func CreateAndConnectTwo(t testing.TB, verbose bool) (nodeA *Core, nodeB *Core) {
	var err error

	cfgA, cfgB := config.GenerateConfig(), config.GenerateConfig()
	if err = cfgA.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	if err = cfgB.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}

	logger := GetLoggerWithPrefix("", false)
	logger.EnableLevel("debug")

	if nodeA, err = New(cfgA.Certificate, logger); err != nil {
		t.Fatal(err)
	}
	if nodeB, err = New(cfgB.Certificate, logger); err != nil {
		t.Fatal(err)
	}

	nodeAListenURL, err := url.Parse("tcp://localhost:0")
	if err != nil {
		t.Fatal(err)
	}
	nodeAListener, err := nodeA.Listen(nodeAListenURL, "")
	if err != nil {
		t.Fatal(err)
	}
	nodeAURL, err := url.Parse("tcp://" + nodeAListener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err = nodeB.CallPeer(nodeAURL, ""); err != nil {
		t.Fatal(err)
	}

	time.Sleep(100 * time.Millisecond)

	if l := len(nodeA.GetPeers()); l != 1 {
		t.Fatal("unexpected number of peers", l)
	}
	if l := len(nodeB.GetPeers()); l != 1 {
		t.Fatal("unexpected number of peers", l)
	}

	return nodeA, nodeB
}

// WaitConnected blocks until either nodes negotiated DHT or 5 seconds passed.
func WaitConnected(nodeA, nodeB *Core) bool {
	// It may take up to 3 seconds, but let's wait 5.
	for range 50 {
		time.Sleep(100 * time.Millisecond)
		/*
			if len(nodeA.GetPeers()) > 0 && len(nodeB.GetPeers()) > 0 {
				return true
			}
		*/
		if len(nodeA.GetTree()) > 1 && len(nodeB.GetTree()) > 1 {
			time.Sleep(3 * time.Second) // FIXME hack, there's still stuff happening internally
			return true
		}
	}
	return false
}

// CreateEchoListener creates a routine listening on nodeA. It expects repeats messages of length bufLen.
// It returns a channel used to synchronize the routine with caller.
func CreateEchoListener(t testing.TB, nodeA *Core, bufLen int, repeats int) chan struct{} {
	// Start routine
	done := make(chan struct{})
	go func() {
		buf := make([]byte, bufLen)
		res := make([]byte, bufLen)
		for range repeats {
			n, from, err := nodeA.ReadFrom(buf)
			if err != nil {
				t.Error(err)
				return
			}
			if n != bufLen {
				t.Error("missing data")
				return
			}
			copy(res, buf)
			copy(res[8:24], buf[24:40])
			copy(res[24:40], buf[8:24])
			_, err = nodeA.WriteTo(res, from)
			if err != nil {
				t.Error(err)
			}
		}
		done <- struct{}{}
	}()

	return done
}

// TestCore_Start_Connect checks if two nodes can connect together.
func TestCore_Start_Connect(t *testing.T) {
	CreateAndConnectTwo(t, true)
}

// TestCore_Start_Transfer checks that messages can be passed between nodes (in both directions).
func TestCore_Start_Transfer(t *testing.T) {
	nodeA, nodeB := CreateAndConnectTwo(t, true)
	defer nodeA.Stop()
	defer nodeB.Stop()

	msgLen := 1500
	done := CreateEchoListener(t, nodeA, msgLen, 1)

	if !WaitConnected(nodeA, nodeB) {
		t.Fatal("nodes did not connect")
	}

	// Send
	msg := make([]byte, msgLen)
	_, _ = rand.Read(msg[40:])
	msg[0] = 0x60
	copy(msg[8:24], nodeB.Address())
	copy(msg[24:40], nodeA.Address())
	_, err := nodeB.WriteTo(msg, nodeA.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, msgLen)
	_, _, err = nodeB.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(msg[40:], buf[40:]) {
		t.Fatal("expected echo")
	}
	<-done
}

// BenchmarkCore_Start_Transfer estimates the possible transfer between nodes (in MB/s).
func BenchmarkCore_Start_Transfer(b *testing.B) {
	nodeA, nodeB := CreateAndConnectTwo(b, false)

	msgLen := 1500 // typical MTU
	done := CreateEchoListener(b, nodeA, msgLen, b.N)

	if !WaitConnected(nodeA, nodeB) {
		b.Fatal("nodes did not connect")
	}

	// Send
	msg := make([]byte, msgLen)
	_, _ = rand.Read(msg[40:])
	msg[0] = 0x60
	copy(msg[8:24], nodeB.Address())
	copy(msg[24:40], nodeA.Address())

	buf := make([]byte, msgLen)

	b.SetBytes(int64(msgLen))
	b.ResetTimer()

	addr := nodeA.LocalAddr()
	for i := 0; i < b.N; i++ {
		_, err := nodeB.WriteTo(msg, addr)
		if err != nil {
			b.Fatal(err)
		}
		_, _, err = nodeB.ReadFrom(buf)
		if err != nil {
			b.Fatal(err)
		}
	}
	<-done
}

func TestAllowedPublicKeys(t *testing.T) {
	logger := GetLoggerWithPrefix("", false)
	cfgA, cfgB := config.GenerateConfig(), config.GenerateConfig()
	require_NoError(t, cfgA.GenerateSelfSignedCertificate())
	require_NoError(t, cfgB.GenerateSelfSignedCertificate())

	nodeA, err := New(cfgA.Certificate, logger, AllowedPublicKey("abcdef"))
	require_NoError(t, err)
	defer nodeA.Stop()

	nodeB, err := New(cfgB.Certificate, logger)
	require_NoError(t, err)
	defer nodeB.Stop()

	u, err := url.Parse("tcp://localhost:0")
	require_NoError(t, err)

	l, err := nodeA.Listen(u, "")
	require_NoError(t, err)

	u, err = url.Parse("tcp://" + l.Addr().String())
	require_NoError(t, err)

	require_NoError(t, nodeB.AddPeer(u, ""))

	time.Sleep(time.Second)

	peers := nodeB.GetPeers()
	require_Equal(t, len(peers), 1)
	require_True(t, !peers[0].Up)
	require_True(t, peers[0].LastError != nil)
}

func TestAllowedPublicKeysLocal(t *testing.T) {
	logger := GetLoggerWithPrefix("", false)
	cfgA, cfgB := config.GenerateConfig(), config.GenerateConfig()
	require_NoError(t, cfgA.GenerateSelfSignedCertificate())
	require_NoError(t, cfgB.GenerateSelfSignedCertificate())

	nodeA, err := New(cfgA.Certificate, logger, AllowedPublicKey("abcdef"))
	require_NoError(t, err)
	defer nodeA.Stop()

	nodeB, err := New(cfgB.Certificate, logger)
	require_NoError(t, err)
	defer nodeB.Stop()

	u, err := url.Parse("tcp://localhost:0")
	require_NoError(t, err)

	l, err := nodeA.ListenLocal(u, "")
	require_NoError(t, err)

	u, err = url.Parse("tcp://" + l.Addr().String())
	require_NoError(t, err)

	require_NoError(t, nodeB.AddPeer(u, ""))

	time.Sleep(time.Second)

	peers := nodeB.GetPeers()
	require_Equal(t, len(peers), 1)
	require_True(t, peers[0].Up)
	require_True(t, peers[0].LastError == nil)
}

func TestGroupPassword(t *testing.T) {
	logger := GetLoggerWithPrefix("", false)
	cfgA, cfgB, cfgC := config.GenerateConfig(), config.GenerateConfig(), config.GenerateConfig()
	require_NoError(t, cfgA.GenerateSelfSignedCertificate())
	require_NoError(t, cfgB.GenerateSelfSignedCertificate())
	require_NoError(t, cfgC.GenerateSelfSignedCertificate())

	nodeA, err := New(cfgA.Certificate, logger, GroupPassword("test-group-password"))
	require_NoError(t, err)
	defer nodeA.Stop()

	nodeB, err := New(cfgB.Certificate, logger, GroupPassword("test-group-password"))
	require_NoError(t, err)
	defer nodeB.Stop()

	nodeC, err := New(cfgC.Certificate, logger, GroupPassword("different-test-group-password"))
	require_NoError(t, err)
	defer nodeC.Stop()

	pathFound := map[string]chan struct{}{
		nodeB.LocalAddr().String(): make(chan struct{}, 1),
		nodeC.LocalAddr().String(): make(chan struct{}, 1),
	}
	nodeA.SetPathNotify(func(key ed25519.PublicKey) {
		pathFound[hex.EncodeToString(key)] <- struct{}{}
	})

	u, err := url.Parse("tcp://localhost:0")
	require_NoError(t, err)

	l, err := nodeA.Listen(u, "")
	require_NoError(t, err)

	u, err = url.Parse("tcp://" + l.Addr().String())
	require_NoError(t, err)

	require_NoError(t, nodeB.AddPeer(u, ""))
	require_NoError(t, nodeC.AddPeer(u, ""))

	require_True(t, WaitConnected(nodeA, nodeB))
	require_True(t, WaitConnected(nodeA, nodeC))

	var connA net.PacketConn = nodeA.PacketConn
	var connB net.PacketConn = nodeB.PacketConn
	var connC net.PacketConn = nodeC.PacketConn

	go func() {
		var buf [1024]byte
		for t.Context().Err() == nil {
			// Needed as encrypted package relies on ReadFrom to process session acks.
			_, _, _ = connA.ReadFrom(buf[:])
		}
	}()

	matchingPasswordMessage := []byte("matching group password")
	differentPasswordMessage := []byte("different group password")

	_, err = connA.WriteTo(matchingPasswordMessage, connB.LocalAddr())
	require_NoError(t, err)

	_, err = connA.WriteTo(differentPasswordMessage, connC.LocalAddr())
	require_NoError(t, err)

	<-pathFound[nodeB.LocalAddr().String()]
	<-pathFound[nodeC.LocalAddr().String()]

	var buf [1024]byte
	deadline := time.Now().Add(3 * time.Second)
	require_NoError(t, connB.SetReadDeadline(deadline))
	require_NoError(t, connC.SetReadDeadline(deadline))

	n, from, err := connB.ReadFrom(buf[:])
	require_NoError(t, err)
	require_Equal(t, from.String(), connA.LocalAddr().String())
	require_True(t, bytes.Equal(buf[:n], matchingPasswordMessage))

	_, _, err = connC.ReadFrom(buf[:])
	require_Error(t, err)
}

// yggtail: admission applies identically to local and regular handshakes.
func TestKeyFilterHandshake(t *testing.T) {
	for _, tc := range []struct {
		name  string
		kind  linkType
		local bool
	}{
		{"inbound", linkTypeIncoming, false}, {"outbound", linkTypeEphemeral, false}, {"local", linkTypeIncoming, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.GenerateConfig()
			require_NoError(t, cfg.GenerateSelfSignedCertificate())
			remote, secret, err := ed25519.GenerateKey(nil)
			require_NoError(t, err)
			c, err := New(cfg.Certificate, nil, KeyFilter(func(key ed25519.PublicKey, inbound bool) bool {
				if !key.Equal(remote) || inbound != (tc.kind == linkTypeIncoming) {
					t.Error("incorrect filter arguments")
				}
				return false
			}))
			require_NoError(t, err)
			defer c.Stop()
			local, peer := net.Pipe()
			defer local.Close()
			defer peer.Close()
			go func() {
				var m version_metadata
				if err := m.decode(peer, nil); err != nil {
					return
				}
				m = version_getBaseMetadata()
				m.publicKey = remote
				wire, err := m.encode(secret, nil)
				if err == nil {
					_, _ = peer.Write(wire)
				}
			}()
			err = c.links.handler(tc.kind, linkOptions{}, &linkConn{Conn: local}, nil, tc.local)
			if err == nil || err.Error() != "key not allowed" {
				t.Fatalf("handshake error = %v", err)
			}
		})
	}
}

// yggtail: extensions are delivered by encrypted sessions, independent of IP traffic.
func TestExtAndCloseLinks(t *testing.T) {
	a, b := CreateAndConnectTwo(t, false)
	defer a.Stop()
	defer b.Stop()
	if !WaitConnected(a, b) {
		t.Fatal("nodes did not connect")
	}
	peers := a.GetPeers()
	if len(peers) != 1 || peers[0].RemoteAddr == "" {
		t.Fatal("missing transport address")
	}
	got := make(chan string, 1)
	a.SetExtHandler(func(from ed25519.PublicKey, sub byte, body []byte) {
		if from.Equal(b.PublicKey()) && sub == 3 {
			got <- string(body)
		}
	})
	go func() { _, _, _ = a.ReadFrom(make([]byte, 64)) }()
	go func() { _, _, _ = b.ReadFrom(make([]byte, 64)) }()
	if err := b.SendExt(a.PublicKey(), 3, make([]byte, MaxExtBodySize+1)); err == nil {
		t.Fatal("oversize message accepted")
	}
	require_NoError(t, b.SendExt(a.PublicKey(), 3, []byte("hello")))
	select {
	case v := <-got:
		if v != "hello" {
			t.Fatalf("got %q", v)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("extension not delivered")
	}
	a.CloseLinksTo(b.PublicKey())
	deadline := time.Now().Add(3 * time.Second)
	for len(a.GetPeers()) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(a.GetPeers()) > 0 {
		t.Fatal("revoked peer still connected")
	}
}

// yggtail: excess messages from one sender do not use another sender's budget.
func TestExtRateLimit(t *testing.T) {
	var c Core
	delivered := make(chan byte, 60)
	c.SetExtHandler(func(_ ed25519.PublicKey, sub byte, _ []byte) { delivered <- sub })
	for range 52 {
		c.proto.receiveExt(keyArray{1}, []byte{1})
	}
	c.proto.receiveExt(keyArray{2}, []byte{2})
	c.proto.receiveExt(keyArray{3}, make([]byte, MaxExtBodySize+2))
	counts := map[byte]int{}
	for range 51 {
		select {
		case s := <-delivered:
			counts[s]++
		case <-time.After(time.Second):
			t.Fatal("missing deliveries")
		}
	}
	if counts[1] != 50 || counts[2] != 1 {
		t.Fatal(counts)
	}
	select {
	case <-delivered:
		t.Fatal("unexpected delivery")
	case <-time.After(25 * time.Millisecond):
	}
}
