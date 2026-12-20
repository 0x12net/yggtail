package trust

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
)

func key(n byte) ed25519.PrivateKey     { return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, 32)) }
func node(n byte) *keys.MLDSA65Identity { return root(n ^ 0x80) }
func root(n byte) *keys.MLDSA65Identity {
	k, err := keys.NewMLDSA65Identity(bytes.Repeat([]byte{n}, 32))
	if err != nil {
		panic(err)
	}
	return k
}
func signed(t *testing.T, id string, n uint64, roots []keys.RootID, k *keys.MLDSA65Identity) []byte {
	t.Helper()
	m := manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: id, Serial: n, BaseDomain: "home"}, RootKeys: roots, Nodes: []manifest.Node{{Name: "nas", Key: node(10).IDHex()}}, ACL: []manifest.Rule{}}
	b, err := manifest.Sign(&m, k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func newState(t *testing.T, id string, roots []keys.RootID, serial uint64, raw []byte) State {
	t.Helper()
	state, err := NewState(id, roots, serial, raw)
	if err != nil {
		t.Fatal(err)
	}
	return state
}
func payloadHash(t *testing.T, raw []byte) string {
	t.Helper()
	hash, err := PayloadHash(raw)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}
func storeState(t *testing.T, dir string, state State) {
	t.Helper()
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := AtomicWrite(filepath.Join(dir, "trust.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
}
func store(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := Initialize(dir, "a1b2c3", []keys.RootID{root(0).RootID()}); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(dir, "a1b2c3", []keys.RootID{root(1).RootID()}); !errors.Is(err, os.ErrExist) {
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
	a, b := root(0).RootID(), root(1).RootID()
	accept := func(n uint64, roots []keys.RootID, signer byte) {
		t.Helper()
		if err := s.Accept(signed(t, "a1b2c3", n, roots, root(signer)), ""); err != nil {
			t.Fatal(err)
		}
	}
	accept(2, []keys.RootID{a}, 0)
	for _, raw := range [][]byte{signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), signed(t, "a1b2c3", 2, []keys.RootID{a, b}, root(0)), signed(t, "d4e5f6", 3, []keys.RootID{a}, root(0))} {
		if err := s.Accept(raw, ""); err == nil || !s.Rejected(Hash(raw)) {
			t.Fatal("accepted rollback or foreign id")
		}
	}
	// The accepted payload again is neither a commit nor a rejection.
	if raw := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0)); !errors.Is(s.Accept(raw, ""), ErrAlreadyAccepted) || s.Rejected(Hash(raw)) {
		t.Fatal("the accepted payload again")
	}
	accept(3, []keys.RootID{a, b}, 0)
	accept(4, []keys.RootID{b}, 1)
	reopened, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	state, m, raw := reopened.Snapshot()
	if len(state.RootKeys) != 1 || state.RootKeys[0] != b || m.Network.Serial != 4 || len(raw) == 0 {
		t.Fatal(state, m)
	}
	if err := s.Accept(signed(t, "a1b2c3", 5, []keys.RootID{a}, root(0)), ""); err == nil {
		t.Fatal("accepted removed root")
	}
}
func TestMissedRotation(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	member, stranger := node(10).IDHex(), node(11).IDHex()
	s.now = func() time.Time { return time.Unix(100, 0) }
	raw := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(1))
	if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() != nil {
		t.Fatal("recorded without a manifest", err)
	}
	s.rejected = nil
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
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
	if missed == nil || missed.Serial != 3 || missed.From != "nas" || len(missed.SignerFPs) != 1 || missed.SignerFPs[0] != keys.RootFingerprint(root(1).RootID()) {
		t.Fatalf("record = %+v", missed)
	}
	if err := s.Accept(signed(t, "a1b2c3", 2, []keys.RootID{a, b}, root(0)), ""); err != nil || s.Missed() != nil {
		t.Fatal("record survived an accepted manifest", err)
	}
	if s.Rejected(Hash(raw)) {
		t.Fatal("cache survived root rotation")
	}
	if err := s.Accept(raw, member); err != nil || s.Missed() != nil {
		t.Fatal(err)
	}
}

// Audit finding S-14: a member's relay of an envelope signed by its own key
// with the highest serial neither outlives the next accepted manifest nor
// hides a genuine record with a lower serial.
func TestMissedRotationUnreachableSerial(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	forged := signed(t, "a1b2c3", math.MaxUint64, []keys.RootID{a}, node(10))
	genuine := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(1))
	if err := s.Accept(forged, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil || s.Missed().Serial != math.MaxUint64 {
		t.Fatal("forged record:", err, s.Missed())
	}
	if err := s.Accept(genuine, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed().Serial != 3 {
		t.Fatal("lower genuine record not kept:", err, s.Missed())
	}
	for _, raw := range [][]byte{forged, genuine} {
		if s.Accept(raw, member) == nil || s.Missed().Serial != 3 {
			t.Fatal("a later record replaced the lowest:", s.Missed())
		}
	}
	// Any accepted manifest clears the record; a rotation still missed is
	// fetched and recorded again.
	if err := s.Accept(signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0)), ""); err != nil || s.Missed() != nil {
		t.Fatal("record survived an accepted manifest:", err, s.Missed())
	}
	if s.Rejected(Hash(genuine)) {
		t.Fatal("missed rotation is not fetched again")
	}
	if err := s.Accept(genuine, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil || s.Missed().Serial != 3 {
		t.Fatal("missed rotation not recorded again:", err, s.Missed())
	}
	// Never over push.
	s2 := store(t)
	if err := s2.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	if err := s2.AcceptPushed(genuine); !errors.Is(err, manifest.ErrUnknownSigner) || s2.Missed() != nil {
		t.Fatal("push recorded:", err, s2.Missed())
	}
}

// A pushed envelope comes from a non-member: an unknown signer is cached but
// never recorded, a later relay by a member still records it, and a serial
// that is not newer is reported as such and not cached.
func TestAcceptPushed(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	if err := s.AcceptPushed(signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))); err != nil {
		t.Fatal(err)
	}
	old := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))
	for range 2 {
		if err := s.AcceptPushed(old); !errors.Is(err, ErrNotNewer) || s.Rejected(Hash(old)) {
			t.Fatal("not newer:", err)
		}
	}
	rotated := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(1))
	if err := s.AcceptPushed(rotated); !errors.Is(err, manifest.ErrUnknownSigner) || s.Rejected(Hash(rotated)) || s.Missed() != nil {
		t.Fatal("unknown signer:", err, s.Missed())
	}
	if err := s.Accept(rotated, node(10).IDHex()); err == nil || s.Missed() == nil || s.Missed().Serial != 3 {
		t.Fatal("member relay after a push not recorded:", err, s.Missed())
	}
	if !s.Rejected(Hash(rotated)) {
		t.Fatal("envelope relayed by a member is fetched again")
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
	a, b := root(0).RootID(), root(1).RootID()
	for n, roots := range [][]keys.RootID{{a}, {b}} {
		// The second manifest is signed only by the root it removes.
		if err := s.Accept(signed(t, "a1b2c3", uint64(n+1), roots, root(0)), ""); err != nil {
			t.Fatal(err)
		}
	}
	reopened, err := Open(s.dir)
	if err != nil || reopened.Ignored() != nil {
		t.Fatal(err, reopened.Ignored())
	}
	state, m, _ := reopened.Snapshot()
	if state.RootKeys[0] != b || m == nil || m.Network.Serial != 2 || m.Nodes[0].Key != node(10).IDHex() {
		t.Fatal(state, m)
	}
}
func TestIgnoredManifest(t *testing.T) {
	a := root(0).RootID()
	good := signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0))
	for _, raw := range [][]byte{good[:len(good)/2], signed(t, "d4e5f6", 1, []keys.RootID{a}, root(0))} {
		s := store(t)
		state := newState(t, "a1b2c3", []keys.RootID{a}, 1, good)
		state.Manifest = raw
		storeState(t, s.dir, state)
		reopened, err := Open(s.dir)
		if err != nil || reopened.Ignored() == nil {
			t.Fatal(err)
		}
		if _, m, _ := reopened.Snapshot(); m != nil {
			t.Fatal("pending node has a manifest")
		}
	}
	// A valid envelope of this network whose payload is not the floor's is
	// ignored; only an envelope of the floor's own payload is taken again.
	s := store(t)
	floor := signed(t, "a1b2c3", 5, []keys.RootID{a}, root(0))
	mismatched := newState(t, "a1b2c3", []keys.RootID{a}, 5, floor)
	mismatched.Manifest = signed(t, "a1b2c3", 5, []keys.RootID{a, root(1).RootID()}, root(0))
	storeState(t, s.dir, mismatched)
	r, err := Open(s.dir)
	if err != nil || r.Ignored() == nil {
		t.Fatal("an envelope that is not the floor's was loaded", err)
	}
	if _, m, _ := r.Snapshot(); m != nil {
		t.Fatal("a mismatched envelope was loaded")
	}
	if err := r.AcceptPushed(mismatched.Manifest); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("the mismatched envelope at the floor: %v", err)
	}
	if err := r.AcceptPushed(floor); err != nil {
		t.Fatalf("the floor's envelope: %v", err)
	}
}

// Audit finding I1: a relayed envelope is checked by signature first; an
// unknown signer still records a missed rotation from the id and serial
// alone, without validating the payload.
func TestRelayedSignatureFirst(t *testing.T) {
	s := store(t)
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	invalid := []byte(`{"v":3,"network":{"id":"a1b2c3","serial":5},"nodes":"not a list"}`)
	raw, err := manifest.SignRootEnvelope(invalid, root(1))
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
	other, err := manifest.SignRootEnvelope([]byte(`{"v":3,"network":{"id":"a1b2c3","serial":6},"nodes":"x"}`), root(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(other, member); err == nil || errors.Is(err, manifest.ErrUnknownSigner) || s.Missed().Serial != 5 {
		t.Fatalf("invalid trusted payload: %v, missed %+v", err, s.Missed())
	}
	// A foreign network id under an unknown signer records nothing.
	s2 := store(t)
	if err := s2.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	if err := s2.Accept(signed(t, "ffffff", 9, []keys.RootID{root(1).RootID()}, root(1)), member); !errors.Is(err, manifest.ErrUnknownSigner) || s2.Missed() != nil {
		t.Fatalf("foreign id: %v, missed %+v", err, s2.Missed())
	}
}

// An envelope rejected after a relay stays in the cache: only an entry seen
// solely by push is judged again when a member relays it.
func TestRepeatedRelayHitsCache(t *testing.T) {
	s := store(t)
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{signed(t, "ffffff", 9, []keys.RootID{root(1).RootID()}, root(1)), signed(t, "a1b2c3", 1, []keys.RootID{root(1).RootID()}, root(1))} {
		if err := s.Accept(raw, member); !errors.Is(err, manifest.ErrUnknownSigner) {
			t.Fatalf("first relay: %v", err)
		}
		if err := s.Accept(raw, member); err == nil || err.Error() != "previously rejected envelope" {
			t.Fatalf("second relay bypassed the cache: %v", err)
		}
	}
	rotated := signed(t, "a1b2c3", 3, []keys.RootID{root(1).RootID()}, root(1))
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

func TestLegacyRootFormatsRejected(t *testing.T) {
	dir := t.TempDir()
	legacy := keys.RootID(hex.EncodeToString(key(0).Public().(ed25519.PublicKey)))
	if err := AtomicWrite(filepath.Join(dir, "trust.json"), []byte(`{"v":1,"id":"a1b2c3","root_keys":["`+legacy.String()+`"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("legacy trust state was read as root IDs")
	}
	if err := AtomicWrite(filepath.Join(dir, "trust.json"), []byte(`{"v":2,"id":"a1b2c3","root_keys":["`+root(0).IDHex()+`"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("transitional trust state accepted")
	}

	// Even a v2 trust state with the same textual value cannot make an old
	// Ed25519 manifest envelope acceptable as an ML-DSA root signature.
	if err := os.Remove(filepath.Join(dir, "trust.json")); err != nil {
		t.Fatal(err)
	}
	if err := Initialize(dir, "a1b2c3", []keys.RootID{legacy}); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"network":{"id":"a1b2c3","serial":1}}`)
	old, err := json.Marshal(manifest.Envelope{V: 1, Payload: payload, Sigs: []manifest.Signature{{Key: string(legacy), Sig: ed25519.Sign(key(0), append([]byte("yggtail-manifest-v1\x00"), payload...))}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Accept(old, ""); err == nil {
		t.Fatal("legacy manifest envelope accepted")
	}
}

func TestMissedRotationRequiresValidUnknownSignature(t *testing.T) {
	s := store(t)
	member := node(10).IDHex()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	valid := signed(t, "a1b2c3", 2, []keys.RootID{root(1).RootID()}, root(1))
	e, err := manifest.ParseEnvelope(valid)
	if err != nil {
		t.Fatal(err)
	}
	e.Sigs[0].Sig[0] ^= 1
	forged, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.Accept(forged, member); err == nil || s.Missed() != nil {
			t.Fatal("invalid unknown signature recorded as missed rotation", err)
		}
	}
	if err := s.Accept(valid, member); !errors.Is(err, manifest.ErrUnknownSigner) || s.Missed() == nil {
		t.Fatal("valid unknown signature was not recorded", err)
	}
}

// Audit finding P-02: the rollback floor is kept apart from the envelope,
// so an unreadable stored envelope does not let an older root-signed envelope back
// in, neither by push nor by a member's relay.
func TestFloorSurvivesUnreadableManifest(t *testing.T) {
	s := store(t)
	a := root(0).RootID()
	member := node(10).IDHex()
	old := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))
	if err := s.Accept(old, ""); err != nil {
		t.Fatal(err)
	}
	latest := signed(t, "a1b2c3", 5, []keys.RootID{a}, root(0))
	if err := s.Accept(latest, ""); err != nil {
		t.Fatal(err)
	}
	corrupt := newState(t, "a1b2c3", []keys.RootID{a}, 5, latest)
	corrupt.Manifest = []byte("{corrupt")
	storeState(t, s.dir, corrupt)
	open := func() *Store {
		t.Helper()
		r, err := Open(s.dir)
		if err != nil || r.Ignored() == nil {
			t.Fatal(err, r.Ignored())
		}
		if state, m, _ := r.Snapshot(); m != nil || state.Serial != 5 || state.PayloadHash != payloadHash(t, latest) {
			t.Fatalf("state %+v, manifest %v", state, m)
		}
		return r
	}
	r := open()
	if err := r.AcceptPushed(old); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("push of an old envelope: %v", err)
	}
	if err := r.Accept(old, member); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("gossip of an old envelope: %v", err)
	}
	// Another payload with the floor's serial is not the committed one.
	other := signed(t, "a1b2c3", 5, []keys.RootID{a, root(1).RootID()}, root(0))
	if err := r.Accept(other, member); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("other envelope at the floor: %v", err)
	}
	// The committed envelope itself restores the manifest, once; then it is
	// the accepted one.
	r = open()
	if err := r.AcceptPushed(latest); err != nil {
		t.Fatal(err)
	}
	if err := r.AcceptPushed(latest); !errors.Is(err, ErrAlreadyAccepted) {
		t.Fatalf("second acceptance of the floor: %v", err)
	}
	if err := r.Accept(signed(t, "a1b2c3", 6, []keys.RootID{a}, root(0)), member); err != nil {
		t.Fatal(err)
	}
}

func TestInitializeAtStoresManifest(t *testing.T) {
	dir := t.TempDir()
	a := root(0).RootID()
	raw := signed(t, "a1b2c3", 7, []keys.RootID{a}, root(0))
	if err := InitializeAt(dir, "a1b2c3", []keys.RootID{a}, 7, raw); err != nil {
		t.Fatal(err)
	}
	s, err := Open(dir)
	if err != nil || s.Ignored() != nil {
		t.Fatal(err, s.Ignored())
	}
	if state, m, stored := s.Snapshot(); state.Serial != 7 || m == nil || m.Network.Serial != 7 || !bytes.Equal(stored, raw) {
		t.Fatalf("joined state %+v", state)
	}
	old := signed(t, "a1b2c3", 3, []keys.RootID{a}, root(0))
	if err := s.AcceptPushed(old); !errors.Is(err, ErrNotNewer) {
		t.Fatalf("old envelope below the join floor: %v", err)
	}
}

// failingWrite fails a state write before the rename, leaving the old file,
// or after it (the directory sync), leaving the new one.
func failingWrite(afterRename bool, calls *int) func(string, []byte, fs.FileMode) error {
	return func(path string, data []byte, mode fs.FileMode) error {
		*calls++
		if !afterRename {
			return errors.New("injected failure before the rename")
		}
		if err := statefile.Write(path, data, mode); err != nil {
			return err
		}
		return errors.New("injected failure after the rename")
	}
}

// A one-step root change whose write fails leaves either the old or the new
// state on disk, never new roots with the old manifest, and memory keeps
// the old state. Offers of that serial after the failure do not write again
// until the backoff ends (D-07); a newer serial still writes.
func TestCommitWriteFailure(t *testing.T) {
	a, b := root(0).RootID(), root(1).RootID()
	for _, afterRename := range []bool{false, true} {
		name := map[bool]string{false: "before the rename", true: "after the rename"}[afterRename]
		s := store(t)
		first := signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0))
		if err := s.Accept(first, ""); err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1000, 0)
		s.now = func() time.Time { return now }
		calls := 0
		s.write = failingWrite(afterRename, &calls)
		second := signed(t, "a1b2c3", 2, []keys.RootID{b}, root(0))
		if err := s.Accept(second, ""); !errors.Is(err, ErrStateWrite) || errors.Is(err, ErrWriteBackoff) {
			t.Fatalf("%s: %v", name, err)
		}
		if state, m, raw := s.Snapshot(); state.RootKeys[0] != a || state.Serial != 1 || m.Network.Serial != 1 || !bytes.Equal(raw, first) {
			t.Fatalf("%s: memory changed after a failed write: %+v", name, state)
		}
		r, err := Open(s.dir)
		if err != nil || r.Ignored() != nil {
			t.Fatal(name, err, r.Ignored())
		}
		state, m, raw := r.Snapshot()
		old := state.RootKeys[0] == a && state.Serial == 1 && m.Network.Serial == 1 && bytes.Equal(raw, first)
		renewed := state.RootKeys[0] == b && state.Serial == 2 && m.Network.Serial == 2 && bytes.Equal(raw, second)
		if old == renewed || old == afterRename {
			t.Fatalf("%s: disk holds roots %v, floor %d, manifest %d", name, state.RootKeys, state.Serial, m.Network.Serial)
		}
		// Repeated offers do not write again within the backoff.
		for range 3 {
			if err := s.Accept(second, node(10).IDHex()); !errors.Is(err, ErrWriteBackoff) {
				t.Fatalf("%s: within the backoff: %v", name, err)
			}
		}
		if calls != 1 {
			t.Fatalf("%s: %d writes for repeated offers", name, calls)
		}
		if s.Rejected(Hash(second)) {
			t.Fatalf("%s: a write failure put the envelope into the rejected cache", name)
		}
		// A newer serial is not held back by the failure of an older one.
		third := signed(t, "a1b2c3", 3, []keys.RootID{b}, root(0))
		s.write = statefile.Write
		if err := s.Accept(third, node(10).IDHex()); err != nil {
			t.Fatalf("%s: newer serial within the backoff: %v", name, err)
		}
		if state, m, _ := s.Snapshot(); state.RootKeys[0] != b || m.Network.Serial != 3 {
			t.Fatalf("%s: the newer serial was not committed", name)
		}
	}
}

// After the backoff the failed envelope is written on its next offer.
func TestCommitAfterBackoff(t *testing.T) {
	s := store(t)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	calls := 0
	s.write = failingWrite(false, &calls)
	raw := signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0))
	if err := s.Accept(raw, ""); !errors.Is(err, ErrStateWrite) {
		t.Fatal(err)
	}
	now = now.Add(writeBackoff)
	s.write = statefile.Write
	if err := s.Accept(raw, ""); err != nil {
		t.Fatal(err)
	}
}

// The envelope lives in trust.json; no other file is written.
func TestStateIsOneFile(t *testing.T) {
	s := store(t)
	raw := signed(t, "a1b2c3", 1, []keys.RootID{root(0).RootID()}, root(0))
	if err := s.Accept(raw, ""); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "trust.json" {
		t.Fatalf("state files: %v", entries)
	}
	var state State
	data, _ := os.ReadFile(filepath.Join(s.dir, "trust.json"))
	if err := json.Unmarshal(data, &state); err != nil || !bytes.Equal(state.Manifest, raw) || state.PayloadHash != payloadHash(t, raw) {
		t.Fatal("trust.json does not carry the accepted envelope", err)
	}
}

// variant adds a well-formed signature entry of an unknown signer to raw: the
// payload and its trusted signature stay, the envelope bytes change (D-20).
func variant(t *testing.T, raw []byte) []byte {
	t.Helper()
	e, err := manifest.ParseManifestEnvelope(raw)
	if err != nil {
		t.Fatal(err)
	}
	pub := make([]byte, 1952)
	if _, err := rand.Read(pub); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	e.Sigs = append(e.Sigs, manifest.Signature{Key: hex.EncodeToString(sum[:]), Pub: pub, Sig: make([]byte, keys.MLDSA65SignatureSize)})
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.ParseManifestEnvelope(b); err != nil || bytes.Equal(b, raw) {
		t.Fatal("variant is not a distinct well-formed envelope:", err)
	}
	return b
}

// D-20: a variant of the newest envelope pushed first does not make the
// original bytes a rollback.
func TestFloorVariantThenOriginal(t *testing.T) {
	s := store(t)
	a := root(0).RootID()
	original := signed(t, "a1b2c3", 2, []keys.RootID{a}, root(0))
	v := variant(t, original)
	if err := s.AcceptPushed(v); err != nil {
		t.Fatal(err)
	}
	writes := 0
	s.write = func(path string, data []byte, mode fs.FileMode) error {
		writes++
		return statefile.Write(path, data, mode)
	}
	for _, from := range []string{"", node(10).IDHex()} {
		if err := s.Accept(original, from); !errors.Is(err, ErrAlreadyAccepted) || s.Rejected(Hash(original)) {
			t.Fatalf("original after a variant, from %q: %v", from, err)
		}
	}
	if err := s.AcceptPushed(original); !errors.Is(err, ErrAlreadyAccepted) || !errors.Is(err, ErrNotNewer) {
		t.Fatalf("pushed original after a variant: %v", err)
	}
	if state, m, stored := s.Snapshot(); writes != 0 || m.Network.Serial != 2 || !bytes.Equal(stored, v) || state.PayloadHash != payloadHash(t, original) {
		t.Fatalf("an envelope of the accepted payload changed the state: %d writes", writes)
	}
	// Another payload at the same serial is still not newer, and cached.
	other := signed(t, "a1b2c3", 2, []keys.RootID{a, root(1).RootID()}, root(0))
	if err := s.Accept(other, ""); !errors.Is(err, ErrNotNewer) || errors.Is(err, ErrAlreadyAccepted) || !s.Rejected(Hash(other)) {
		t.Fatalf("another payload at the accepted serial: %v", err)
	}
	if err := s.Accept(signed(t, "a1b2c3", 3, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
}

// D-20: with a damaged stored envelope, any trusted envelope of the floor's
// payload restores the node, whichever variant was committed.
func TestFloorVariantRestoresDamagedState(t *testing.T) {
	a := root(0).RootID()
	original := signed(t, "a1b2c3", 5, []keys.RootID{a}, root(0))
	for _, tc := range []struct {
		name              string
		committed, offers []byte
	}{
		{"variant of the committed original", original, variant(t, original)},
		{"original of a committed variant", variant(t, original), original},
	} {
		s := store(t)
		if err := s.Accept(tc.committed, ""); err != nil {
			t.Fatal(err)
		}
		damaged := newState(t, "a1b2c3", []keys.RootID{a}, 5, tc.committed)
		damaged.Manifest = []byte("{corrupt")
		storeState(t, s.dir, damaged)
		r, err := Open(s.dir)
		if err != nil || r.Ignored() == nil {
			t.Fatal(tc.name, err)
		}
		if err := r.AcceptPushed(tc.offers); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, m, stored := r.Snapshot(); m == nil || m.Network.Serial != 5 || !bytes.Equal(stored, tc.offers) {
			t.Fatal(tc.name, "not restored")
		}
		reopened, err := Open(s.dir)
		if err != nil || reopened.Ignored() != nil {
			t.Fatal(tc.name, err, reopened.Ignored())
		}
	}
	// An envelope of the floor's payload whose only valid signature is of an
	// untrusted key does not restore it.
	s := store(t)
	if err := s.Accept(original, ""); err != nil {
		t.Fatal(err)
	}
	e, err := manifest.ParseManifestEnvelope(original)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := manifest.SignRootEnvelope(e.Payload, root(1))
	if err != nil {
		t.Fatal(err)
	}
	damaged := newState(t, "a1b2c3", []keys.RootID{a}, 5, original)
	damaged.Manifest = nil
	storeState(t, s.dir, damaged)
	r, err := Open(s.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.AcceptPushed(foreign); !errors.Is(err, manifest.ErrUnknownSigner) {
		t.Fatalf("floor payload signed by an untrusted key: %v", err)
	}
}

// A trust.json of version 4 (floor keyed on the envelope) is refused with a
// pointer to trust reset, not opened without its floor.
func TestOldStateRefused(t *testing.T) {
	s := store(t)
	a := root(0).RootID()
	raw := signed(t, "a1b2c3", 3, []keys.RootID{a}, root(0))
	old, err := json.Marshal(map[string]any{"v": 4, "id": "a1b2c3", "root_keys": []keys.RootID{a}, "serial": 3, "manifest_sha256": Hash(raw), "manifest": raw})
	if err != nil {
		t.Fatal(err)
	}
	if err := AtomicWrite(filepath.Join(s.dir, "trust.json"), old, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(s.dir); !errors.Is(err, errOldState) {
		t.Fatalf("version 4 state: %v", err)
	}
}

// D-21: a pushed envelope of an unknown signer never reaches the payload
// decoder; a member's relay of it reads only the header.
func TestPushedUnknownSignerPayloadUnread(t *testing.T) {
	s := store(t)
	a, b := root(0).RootID(), root(1).RootID()
	if err := s.Accept(signed(t, "a1b2c3", 1, []keys.RootID{a}, root(0)), ""); err != nil {
		t.Fatal(err)
	}
	calls := 0
	s.header = func(e *manifest.Envelope) (manifest.Header, error) { calls++; return e.Header() }
	rotated := signed(t, "a1b2c3", 2, []keys.RootID{b}, root(1))
	if err := s.AcceptPushed(rotated); !errors.Is(err, manifest.ErrUnknownSigner) || calls != 0 {
		t.Fatalf("push of an unknown signer: %v, %d header reads", err, calls)
	}
	if err := s.Accept(rotated, node(10).IDHex()); !errors.Is(err, manifest.ErrUnknownSigner) || calls != 1 || s.Missed() == nil {
		t.Fatalf("member relay: %v, %d header reads, record %v", err, calls, s.Missed())
	}
}
