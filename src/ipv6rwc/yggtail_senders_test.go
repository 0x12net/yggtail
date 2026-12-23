package ipv6rwc

import (
	"crypto/ed25519"
	"encoding/binary"
	"net/url"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	iwt "github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func senderKey(n int) ed25519.PublicKey {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	binary.BigEndian.PutUint32(key[4:], uint32(n))
	return key
}

func TestSenderMemo(t *testing.T) {
	var s senderMemo
	check := func(n int) {
		t.Helper()
		key := senderKey(n)
		info := s.info(key)
		if info.key != keyArray(key) || info.address != *address.AddrForKey(key) || info.subnet != *address.SubnetForKey(key) {
			t.Fatalf("wrong entry for key %d", n)
		}
		if s.info(key) != info {
			t.Fatalf("key %d not remembered", n)
		}
		if len(s.infos) > maxSenders {
			t.Fatalf("%d entries", len(s.infos))
		}
	}
	for n := range 2*maxSenders + 10 {
		check(n)
	}
	check(0) // dropped when the map was full, derived again
	// The caller may reuse the key's memory.
	key := senderKey(1)
	info := s.info(key)
	clear(key)
	if info.key != keyArray(senderKey(1)) {
		t.Fatal("entry shares the caller's key")
	}
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Go(func() {
			for n := range 1000 {
				key := senderKey(n * (g + 1))
				if s.info(key).address != *address.AddrForKey(key) {
					t.Error("wrong address under concurrent use")
					return
				}
			}
		})
	}
	wg.Wait()
}

// The source checks of readPC with scheme v2, on the first packet of a sender
// (memo miss) and on later ones (hit). SetNetwork cannot be undone, so the test
// runs in a process of its own.
func TestReadPCSourcesV2(t *testing.T) {
	const env = "YGGTAIL_TEST_SCHEME_V2"
	if os.Getenv(env) == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestReadPCSourcesV2$", "-test.timeout=60s")
		cmd.Env = append(os.Environ(), env+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	address.SetNetwork([3]byte{0xa1, 0xb2, 0xc3})
	newNode := func() *core.Core {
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
	a, b := newNode(), newNode()
	ra := NewReadWriteCloser(a)
	listen, _ := url.Parse("tcp://127.0.0.1:0")
	l, err := a.Listen(listen, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := b.CallPeer(&url.URL{Scheme: "tcp", Host: l.Addr().String()}, ""); err != nil {
		t.Fatal(err)
	}
	var member atomic.Bool
	var asked atomic.Int64
	member.Store(true)
	ra.SetSourceFilter(func(k ed25519.PublicKey) bool {
		asked.Add(1)
		return member.Load() && k.Equal(b.PublicKey())
	})
	go func() { _, _, _ = b.ReadFrom(make([]byte, 64)) }()
	got := make(chan byte, 64)
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, err := ra.Read(buf); err != nil {
				return
			}
			got <- buf[40]
		}
	}()
	own, stranger := *address.AddrForKey(b.PublicKey()), *address.AddrForKey(senderKey(7))
	send := func(src address.Address, mark byte) {
		t.Helper()
		packet := make([]byte, 41)
		packet[0], packet[40] = 0x60, mark
		dst := ra.Address()
		copy(packet[8:24], src[:])
		copy(packet[24:40], dst[:])
		if _, err := b.WriteTo(packet, iwt.Addr(a.PublicKey())); err != nil {
			t.Fatal(err)
		}
	}
	// refused sends until readPC has looked at a packet and expects none out.
	refused := func(what string, src address.Address) {
		t.Helper()
		before := asked.Load()
		for deadline := time.Now().Add(10 * time.Second); asked.Load() == before; {
			if time.Now().After(deadline) {
				t.Fatal(what, "did not arrive")
			}
			send(src, 'x')
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		select {
		case mark := <-got:
			t.Fatalf("%s delivered (%q)", what, mark)
		default:
		}
	}
	delivered := func(src address.Address) {
		t.Helper()
		send(src, 'o')
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("own source refused")
		}
	}
	remembered := func() int {
		ra.senders.mutex.Lock()
		defer ra.senders.mutex.Unlock()
		return len(ra.senders.infos)
	}
	refused("spoofed source on a miss", stranger)
	if remembered() != 1 {
		t.Fatal("sender not remembered")
	}
	delivered(own)
	refused("spoofed source on a hit", stranger)
	member.Store(false)
	refused("removed member", own)
	if remembered() != 1 {
		t.Fatal("the test expects the removed member's entry to remain")
	}
	member.Store(true)
	delivered(own)
}
