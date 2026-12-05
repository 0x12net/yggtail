package trust

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func key(n byte) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
func signed(t *testing.T, id string, n uint64, roots []string, k ed25519.PrivateKey) []byte {
	t.Helper()
	m := manifest.Manifest{Network: manifest.Network{ID: id, Serial: n, BaseDomain: "home"}, RootKeys: roots, Nodes: []manifest.Node{{Name: "nas", Key: keys.PublicHex(key(10))}}, ACL: []manifest.Rule{}}
	b, err := manifest.Sign(&m, k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func store(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := Initialize(dir, "a1b2c3", []string{keys.PublicHex(key(0))}); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(dir, "a1b2c3", []string{keys.PublicHex(key(1))}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("reinitialization = %v", err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func TestAcceptanceAndRotation(t *testing.T) {
	s := store(t)
	a, b := keys.PublicHex(key(0)), keys.PublicHex(key(1))
	accept := func(n uint64, roots []string, signer byte) {
		t.Helper()
		if err := s.Accept(signed(t, "a1b2c3", n, roots, key(signer))); err != nil {
			t.Fatal(err)
		}
	}
	accept(2, []string{a}, 0)
	for _, raw := range [][]byte{signed(t, "a1b2c3", 1, []string{a}, key(0)), signed(t, "a1b2c3", 2, []string{a}, key(0)), signed(t, "d4e5f6", 3, []string{a}, key(0))} {
		if err := s.Accept(raw); err == nil || !s.Rejected(Hash(raw)) {
			t.Fatal("accepted rollback or foreign id")
		}
	}
	accept(3, []string{a, b}, 0)
	accept(4, []string{b}, 1)
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, m, raw := reopened.Snapshot()
	if len(state.RootKeys) != 1 || state.RootKeys[0] != b || m.Network.Serial != 4 || len(raw) == 0 {
		t.Fatal(state, m)
	}
	if err := s.Accept(signed(t, "a1b2c3", 5, []string{a}, key(0))); err == nil {
		t.Fatal("accepted removed root")
	}
}
func TestStale(t *testing.T) {
	s := store(t)
	a, b := keys.PublicHex(key(0)), keys.PublicHex(key(1))
	now := time.Unix(100, 0)
	s.now = func() time.Time { return now }
	raw := signed(t, "a1b2c3", 3, []string{b}, key(1))
	if err := s.Accept(raw); !errors.Is(err, manifest.ErrUnknownSigner) {
		t.Fatal(err)
	}
	now = now.Add(9 * time.Minute)
	if s.Stale() || !s.Rejected(Hash(raw)) {
		t.Fatal("flag or cache at 9 minutes")
	}
	_ = s.Accept(raw)
	now = now.Add(time.Minute)
	if !s.Stale() {
		t.Fatal("missed rotation")
	}
	if err := s.Accept(signed(t, "a1b2c3", 2, []string{a, b}, key(0))); err != nil {
		t.Fatal(err)
	}
	if s.Stale() || s.Rejected(Hash(raw)) {
		t.Fatal("cache survived root rotation")
	}
	if err := s.Accept(raw); err != nil {
		t.Fatal(err)
	}
}
func TestCacheBounds(t *testing.T) {
	s := store(t)
	now := time.Unix(100, 0)
	s.now = func() time.Time { return now }
	for i := range 65 {
		_ = s.Accept([]byte{byte(i)})
	}
	if s.Rejected(Hash([]byte{0})) || !s.Rejected(Hash([]byte{1})) {
		t.Fatal("cache eviction")
	}
	now = now.Add(24 * time.Hour)
	if s.Rejected(Hash([]byte{1})) {
		t.Fatal("cache expiry")
	}
}
func TestRecoverInterruptedRotation(t *testing.T) {
	s := store(t)
	b := keys.PublicHex(key(1))
	raw := signed(t, "a1b2c3", 2, []string{b}, key(0))
	// Fail the second replacement after the new trust state is durable.
	dst := filepath.Join(s.dir, "manifest.signed")
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(raw); err == nil {
		t.Fatal("write should fail")
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	recovered, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, m, _ := recovered.Snapshot()
	if state.RootKeys[0] != b || m.Network.Serial != 2 {
		t.Fatal(state, m)
	}
	if _, err := Open(s.dir); err != nil {
		t.Fatal(err)
	}
	if err := recovered.Accept(signed(t, "a1b2c3", 3, []string{b}, key(0))); err == nil {
		t.Fatal("receipt trusted a new envelope")
	}
}
