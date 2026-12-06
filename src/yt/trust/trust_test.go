package trust

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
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
		if err := s.Accept(signed(t, "a1b2c3", n, roots, key(signer)), ""); err != nil {
			t.Fatal(err)
		}
	}
	accept(2, []string{a}, 0)
	for _, raw := range [][]byte{signed(t, "a1b2c3", 1, []string{a}, key(0)), signed(t, "a1b2c3", 2, []string{a}, key(0)), signed(t, "d4e5f6", 3, []string{a}, key(0))} {
		if err := s.Accept(raw, ""); err == nil || !s.Rejected(Hash(raw)) {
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
	if err := s.Accept(signed(t, "a1b2c3", 5, []string{a}, key(0)), ""); err == nil {
		t.Fatal("accepted removed root")
	}
}
func TestMissedRotation(t *testing.T) {
	s := store(t)
	a, b := keys.PublicHex(key(0)), keys.PublicHex(key(1))
	member, stranger := keys.PublicHex(key(10)), keys.PublicHex(key(11))
	s.now = func() time.Time { return time.Unix(100, 0) }
	raw := signed(t, "a1b2c3", 3, []string{b}, key(1))
	if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() != nil {
		t.Fatal("recorded without a manifest", err)
	}
	s.rejected = nil
	if err := s.Accept(signed(t, "a1b2c3", 1, []string{a}, key(0)), ""); err != nil {
		t.Fatal(err)
	}
	for _, from := range []string{"", stranger} {
		if err := s.Accept(raw, from); err == nil || s.Missed() != nil {
			t.Fatal("recorded from a non-member", from, err)
		}
	}
	if s.Accept(raw, member) == nil || !s.Rejected(Hash(raw)) {
		t.Fatal("accepted unknown signer")
	}
	missed := s.Missed()
	if missed == nil || missed.Serial != 3 || missed.From != "nas" || len(missed.SignerFPs) != 1 || missed.SignerFPs[0] != keys.Fingerprint(key(1).Public().(ed25519.PublicKey)) {
		t.Fatalf("record = %+v", missed)
	}
	if err := s.Accept(signed(t, "a1b2c3", 2, []string{a, b}, key(0)), ""); err != nil || s.Missed() == nil {
		t.Fatal("record cleared by a lower serial", err)
	}
	if s.Rejected(Hash(raw)) {
		t.Fatal("cache survived root rotation")
	}
	if err := s.Accept(raw, member); err != nil || s.Missed() != nil {
		t.Fatal("record survived an equal serial", err)
	}
}

// A pushed envelope comes from a non-member: an unknown signer is cached but
// never recorded, a later relay by a member still records it, and a serial
// that is not newer is reported as such and not cached.
func TestAcceptPushed(t *testing.T) {
	s := store(t)
	a, b := keys.PublicHex(key(0)), keys.PublicHex(key(1))
	if err := s.AcceptPushed(signed(t, "a1b2c3", 2, []string{a}, key(0))); err != nil {
		t.Fatal(err)
	}
	old := signed(t, "a1b2c3", 2, []string{a}, key(0))
	for range 2 {
		if err := s.AcceptPushed(old); !errors.Is(err, ErrNotNewer) || s.Rejected(Hash(old)) {
			t.Fatal("not newer:", err)
		}
	}
	rotated := signed(t, "a1b2c3", 3, []string{b}, key(1))
	if err := s.AcceptPushed(rotated); !errors.Is(err, manifest.ErrUnknownSigner) || !s.Rejected(Hash(rotated)) || s.Missed() != nil {
		t.Fatal("unknown signer:", err, s.Missed())
	}
	if err := s.Accept(rotated, keys.PublicHex(key(10))); err == nil || s.Missed() == nil || s.Missed().Serial != 3 {
		t.Fatal("member relay after a push not recorded:", err, s.Missed())
	}
}

func TestCacheBounds(t *testing.T) {
	s := store(t)
	now := time.Unix(100, 0)
	s.now = func() time.Time { return now }
	for i := range 65 {
		_ = s.Accept([]byte{byte(i)}, "")
	}
	if s.Rejected(Hash([]byte{0})) || !s.Rejected(Hash([]byte{1})) {
		t.Fatal("cache eviction")
	}
	now = now.Add(24 * time.Hour)
	if s.Rejected(Hash([]byte{1})) {
		t.Fatal("cache expiry")
	}
}
func TestRestartAfterRotation(t *testing.T) {
	s := store(t)
	a, b := keys.PublicHex(key(0)), keys.PublicHex(key(1))
	for n, roots := range [][]string{{a}, {b}} {
		// The second manifest is signed only by the root it removes.
		if err := s.Accept(signed(t, "a1b2c3", uint64(n+1), roots, key(0)), ""); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := Open(s.dir)
	if err != nil || reopened.Ignored() != nil {
		t.Fatal(err, reopened.Ignored())
	}
	state, m, _ := reopened.Snapshot()
	if state.RootKeys[0] != b || m == nil || m.Network.Serial != 2 || m.Nodes[0].Key != keys.PublicHex(key(10)) {
		t.Fatal(state, m)
	}
}
func TestCrashBetweenWrites(t *testing.T) {
	s := store(t)
	a, b := keys.PublicHex(key(0)), keys.PublicHex(key(1))
	if err := s.Accept(signed(t, "a1b2c3", 1, []string{a}, key(0)), ""); err != nil {
		t.Fatal(err)
	}
	// trust.json of serial 2 is durable, manifest.signed is still serial 1.
	data, _ := json.Marshal(State{V: 1, ID: "a1b2c3", RootKeys: []string{b}})
	if err := AtomicWrite(filepath.Join(s.dir, "trust.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, m, _ := reopened.Snapshot()
	if state.RootKeys[0] != b || m == nil || m.Network.Serial != 1 {
		t.Fatal(state, m)
	}
	if err := reopened.Accept(signed(t, "a1b2c3", 2, []string{b}, key(1)), ""); err != nil {
		t.Fatal(err)
	}
}
func TestFailedManifestWrite(t *testing.T) {
	s := store(t)
	b := keys.PublicHex(key(1))
	dst := filepath.Join(s.dir, "manifest.signed")
	if err := os.Mkdir(dst, 0700); err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(signed(t, "a1b2c3", 2, []string{b}, key(0)), ""); err == nil {
		t.Fatal("write should fail")
	}
	// Memory matches disk: new roots, no manifest.
	if state, m, _ := s.Snapshot(); state.RootKeys[0] != b || m != nil {
		t.Fatal(state, m)
	}
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if state, m, _ := reopened.Snapshot(); state.RootKeys[0] != b || m != nil {
		t.Fatal(state, m)
	}
}
func TestIgnoredManifest(t *testing.T) {
	a := keys.PublicHex(key(0))
	good := signed(t, "a1b2c3", 1, []string{a}, key(0))
	for _, raw := range [][]byte{good[:len(good)/2], signed(t, "d4e5f6", 1, []string{a}, key(0))} {
		s := store(t)
		if err := os.WriteFile(filepath.Join(s.dir, "manifest.signed"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		reopened, err := Open(s.dir)
		if err != nil || reopened.Ignored() == nil {
			t.Fatal(err)
		}
		if _, m, _ := reopened.Snapshot(); m != nil {
			t.Fatal("pending node has a manifest")
		}
	}
}

// Audit finding I1: a relayed envelope is checked by signature first; an
// unknown signer still records a missed rotation from the id and serial
// alone, without validating the payload.
func TestRelayedSignatureFirst(t *testing.T) {
	s := store(t)
	member := keys.PublicHex(key(10))
	if err := s.Accept(signed(t, "a1b2c3", 1, []string{keys.PublicHex(key(0))}, key(0)), ""); err != nil {
		t.Fatal(err)
	}
	invalid := []byte(`{"network":{"id":"a1b2c3","serial":5},"nodes":"not a list"}`)
	raw, err := manifest.SignEnvelope(manifest.ManifestContext, invalid, key(1))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) {
		t.Fatalf("unknown signer: %v", err)
	}
	if m := s.Missed(); m == nil || m.Serial != 5 || m.From != "nas" {
		t.Fatalf("missed rotation %+v", m)
	}
	// Signed by the trusted root but invalid: a validation error, nothing recorded.
	other, err := manifest.SignEnvelope(manifest.ManifestContext, []byte(`{"network":{"id":"a1b2c3","serial":6},"nodes":"x"}`), key(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(other, member); err == nil || errors.Is(err, manifest.ErrUnknownSigner) || s.Missed().Serial != 5 {
		t.Fatalf("invalid trusted payload: %v, missed %+v", err, s.Missed())
	}
	// A foreign network id under an unknown signer records nothing.
	s2 := store(t)
	if err := s2.Accept(signed(t, "a1b2c3", 1, []string{keys.PublicHex(key(0))}, key(0)), ""); err != nil {
		t.Fatal(err)
	}
	if err := s2.Accept(signed(t, "ffffff", 9, []string{keys.PublicHex(key(1))}, key(1)), member); !errors.Is(err, manifest.ErrUnknownSigner) || s2.Missed() != nil {
		t.Fatalf("foreign id: %v, missed %+v", err, s2.Missed())
	}
}

// An envelope rejected after a relay stays in the cache: only an entry seen
// solely by push is judged again when a member relays it.
func TestRepeatedRelayHitsCache(t *testing.T) {
	s := store(t)
	member := keys.PublicHex(key(10))
	if err := s.Accept(signed(t, "a1b2c3", 1, []string{keys.PublicHex(key(0))}, key(0)), ""); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{signed(t, "ffffff", 9, []string{keys.PublicHex(key(1))}, key(1)), signed(t, "a1b2c3", 1, []string{keys.PublicHex(key(1))}, key(1))} {
		if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) {
			t.Fatalf("first relay: %v", err)
		}
		if err := s.Accept(raw, member); err == nil || err.Error() != "previously rejected envelope" {
			t.Fatalf("second relay bypassed the cache: %v", err)
		}
	}
	rotated := signed(t, "a1b2c3", 3, []string{keys.PublicHex(key(1))}, key(1))
	if err := s.AcceptPushed(rotated); !errors.Is(err, manifest.ErrUnknownSigner) {
		t.Fatal(err)
	}
	if err := s.Accept(rotated, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil {
		t.Fatalf("relay after push: %v, %+v", err, s.Missed())
	}
	if err := s.Accept(rotated, member); err == nil || err.Error() != "previously rejected envelope" {
		t.Fatalf("second relay after push bypassed the cache: %v", err)
	}
}
