package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
)

// Version identifies persisted trust for ML-DSA-65 root and node IDs, with
// the accepted envelope in the same file and the rollback floor keyed on the
// signed payload.
const Version = 5

// writeBackoff is how long a failed state write keeps commits from writing
// again (D-07): every offer of a newer envelope would otherwise repeat it.
const writeBackoff = time.Minute

type State struct {
	V        int           `json:"v"`
	ID       string        `json:"id"`
	RootKeys []keys.RootID `json:"root_keys"`
	// Serial and PayloadHash are the rollback floor: the highest accepted
	// serial and the SHA-256 of that envelope's signed payload. They survive
	// an unreadable stored envelope; only trust reset lowers them. Absent
	// reads as 0.
	Serial      uint64 `json:"serial,omitempty"`
	PayloadHash string `json:"payload_sha256,omitempty"`
	// Manifest is the accepted envelope as received (base64 in JSON), stored
	// in the same file so one atomic replace commits roots, floor and
	// manifest together. Absent before the first manifest.
	Manifest []byte `json:"manifest,omitempty"`
}

// Missed is the newer manifest with the lowest serial that a member relayed
// since the last accepted one and no trusted root signed.
type Missed struct {
	Serial    uint64    `json:"serial"`
	SignerFPs []string  `json:"signer_fps"`
	From      string    `json:"from"`
	Time      time.Time `json:"time"`
}
type rejection struct {
	hash           string
	at             time.Time
	unknown        bool   // signed only by untrusted keys: retried after a rotation
	unknownSerial  uint64 // its serial, when the header named this network and a newer serial
	pushed         bool   // seen only over the push protocol so far
	signersChecked bool   // unknown signatures checked once, only for a member relay
	signerFPs      []string
}

// ErrNotNewer rejects a manifest whose serial is not above the accepted one.
var ErrNotNewer = errors.New("serial must increase")

// ErrAlreadyAccepted is an envelope of the loaded manifest's own payload,
// possibly with other signature entries: nothing changes and it is not a
// rejection. It wraps ErrNotNewer, so a pusher stops offering it.
var ErrAlreadyAccepted = fmt.Errorf("%w: this manifest is already accepted", ErrNotNewer)

// ErrStateWrite reports that an accepted manifest could not be stored, or
// is not stored again within writeBackoff of such a failure. The manifest
// is not applied; it is worth offering again later.
var ErrStateWrite = errors.New("trust state not written")

// ErrWriteBackoff marks an ErrStateWrite that only repeats a recent failure.
var ErrWriteBackoff = errors.New("a write failed recently")

type Store struct {
	mu       sync.Mutex
	dir      string
	state    State
	current  *manifest.Manifest
	raw      []byte
	rejected []rejection
	missed   *Missed
	ignored  error
	now      func() time.Time
	write    func(path string, data []byte, mode fs.FileMode) error
	retryAt  time.Time // no state write before this time after a failed one,
	failedAt uint64    // for serials up to this one
	failed   error
	// header reads id and serial of a member-relayed envelope no trusted
	// root signed ((*manifest.Envelope).Header); a field so a test can see
	// that a pushed one never reaches it.
	header func(*manifest.Envelope) (manifest.Header, error)
}

func Hash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

// PayloadHash is the rollback floor's hash of an envelope: the SHA-256 of
// its signed payload, so signature entries added to or dropped from the
// envelope do not change it.
func PayloadHash(raw []byte) (string, error) {
	e, err := manifest.ParseManifestEnvelope(raw)
	if err != nil {
		return "", err
	}
	return Hash(e.Payload), nil
}
func AtomicWrite(path string, data []byte, mode fs.FileMode) error {
	return statefile.Write(path, data, mode)
}

func Initialize(dir, id string, roots []keys.RootID) error {
	return InitializeAt(dir, id, roots, 0, nil)
}

// InitializeAt is Initialize with the rollback floor of the manifest the
// caller stores next to trust.json (a join): its serial and envelope.
func InitializeAt(dir, id string, roots []keys.RootID, serial uint64, raw []byte) error {
	if !manifest.ValidID(id) {
		return errors.New("invalid network id")
	}
	if err := manifest.ValidateRoots(roots); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	state, err := NewState(id, roots, serial, raw)
	if err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	// Publish using link(2), so competing initializers cannot replace trust.
	stage, err := os.MkdirTemp(dir, ".init-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	path := filepath.Join(stage, "trust.json")
	if err := AtomicWrite(path, data, 0600); err != nil {
		return err
	}
	if err := os.Link(path, filepath.Join(dir, "trust.json")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// NewState is the state of a node that trusts roots and, unless raw is nil,
// has accepted the envelope raw of the given serial; the rollback floor is
// that envelope's serial and payload hash.
func NewState(id string, roots []keys.RootID, serial uint64, raw []byte) (State, error) {
	state := State{V: Version, ID: id, RootKeys: roots}
	if raw != nil {
		hash, err := PayloadHash(raw)
		if err != nil {
			return State{}, err
		}
		state.Serial, state.PayloadHash, state.Manifest = serial, hash, raw
	}
	return state, nil
}

// errOldState names a trust.json written before the floor was keyed on the
// payload (version 4). Its floor cannot be read, so the node does not start
// rather than run without one.
var errOldState = errors.New("trust.json version 4 keeps a rollback floor this version cannot read: run yggtail trust reset, with --manifest-file to keep the manifest")

func Open(dir string) (*Store, error) {
	s := &Store{dir: dir, now: time.Now, write: statefile.Write, header: (*manifest.Envelope).Header}
	b, err := os.ReadFile(filepath.Join(dir, "trust.json"))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &s.state); err != nil {
		return nil, err
	}
	if s.state.V == 4 {
		return nil, errOldState
	}
	if s.state.V != Version || !manifest.ValidID(s.state.ID) {
		return nil, errors.New("invalid trust state")
	}
	if err := manifest.ValidateRoots(s.state.RootKeys); err != nil {
		return nil, err
	}
	raw := s.state.Manifest
	s.state.Manifest = nil
	if raw == nil {
		return s, nil
	}
	// The node verified this envelope when it accepted it, so its
	// signatures are not checked again: roots may have rotated away from
	// its signer.
	var m *manifest.Manifest
	e, err := manifest.ParseManifestEnvelope(raw)
	if err == nil {
		m, _, err = e.Manifest()
	}
	switch {
	case err != nil:
	case m.Network.ID != s.state.ID:
		err = errors.New("foreign network id")
	case Hash(e.Payload) != s.state.PayloadHash:
		err = errors.New("manifest does not match the rollback floor")
	}
	if err != nil {
		s.ignored = err
		return s, nil
	}
	s.current, s.raw = m, raw
	return s, nil
}

// Ignored reports why Open discarded the stored manifest, if it did.
func (s *Store) Ignored() error { return s.ignored }

func (s *Store) Snapshot() (State, *manifest.Manifest, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	state.RootKeys = slices.Clone(state.RootKeys)
	return state, s.current.Clone(), bytes.Clone(s.raw)
}

// serial is the highest accepted serial: the loaded manifest's or the floor
// in trust.json, whichever is higher.
func (s *Store) serial() uint64 {
	if s.current != nil && s.current.Network.Serial > s.state.Serial {
		return s.current.Network.Serial
	}
	return s.state.Serial
}

// newer reports whether an envelope with this serial and payload hash may
// replace the accepted state. An envelope of the floor's own payload is
// accepted again while the loaded manifest is older (an ignored stored
// manifest): it is the manifest the node committed, whatever other signature
// entries its envelope carries.
func (s *Store) newer(serial uint64, payloadHash string) bool {
	if s.current != nil && serial <= s.current.Network.Serial {
		return false
	}
	return serial > s.state.Serial || serial == s.state.Serial && payloadHash == s.state.PayloadHash
}

// same reports whether an envelope with this serial and payload hash carries
// the loaded manifest: same root_keys, id, serial and policy.
func (s *Store) same(serial uint64, payloadHash string) bool {
	return s.current != nil && serial == s.current.Network.Serial && payloadHash == s.state.PayloadHash
}
func (s *Store) prune(now time.Time) {
	s.rejected = slices.DeleteFunc(s.rejected, func(r rejection) bool { return !now.Before(r.at.Add(24 * time.Hour)) })
}
func (s *Store) Rejected(hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune(s.now())
	for _, r := range s.rejected {
		if r.hash == hash {
			// Seen only over the push protocol: a member's relay is still
			// wanted, it may record a missed rotation (see accept).
			return !r.pushed || !r.unknown
		}
	}
	return false
}

// Missed returns the missed rotation record, or nil.
func (s *Store) Missed() *Missed {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.missed == nil {
		return nil
	}
	m := *s.missed
	m.SignerFPs = slices.Clone(m.SignerFPs)
	return &m
}

// record notes a newer envelope signed only by unknown keys. Only a member of
// the current manifest can raise it, so a stranger cannot prompt a trust reset.
func (s *Store) record(raw []byte, rejected *rejection, from string, now time.Time) {
	if s.current == nil {
		return
	}
	i := slices.IndexFunc(s.current.Nodes, func(n manifest.Node) bool { return n.Key == from })
	if i < 0 {
		return
	}
	// Ordinary trust verification skips untrusted signers. A current
	// member's relay is the only reason to inspect their signatures, once
	// per rejected envelope, for the diagnostic missed-rotation record.
	if !rejected.signersChecked {
		rejected.signersChecked = true
		env, err := manifest.ParseManifestEnvelope(raw)
		if err != nil {
			return
		}
		var listed []keys.RootID
		for _, sig := range env.Sigs {
			if id, err := keys.ParseRootID(sig.Key); err == nil {
				listed = append(listed, id)
			}
		}
		signers, err := env.RootSigners(listed)
		if err != nil {
			return
		}
		for _, id := range signers {
			rejected.signerFPs = append(rejected.signerFPs, keys.RootFingerprint(id))
		}
	}
	if len(rejected.signerFPs) == 0 {
		return
	}
	// Keep the lowest serial, so a record cannot carry a serial no manifest
	// reaches. A member can still relay an envelope signed by a key of its
	// own below a genuine one (invariant 24 lets members raise the record).
	if s.missed != nil && s.missed.Serial <= rejected.unknownSerial {
		return
	}
	s.missed = &Missed{Serial: rejected.unknownSerial, SignerFPs: slices.Clone(rejected.signerFPs),
		From: s.current.Nodes[i].Name, Time: now}
}

// Accept verifies and stores raw. from is the hex key of the member that
// relayed it, or empty for a local publication.
func (s *Store) Accept(raw []byte, from string) error { return s.accept(raw, from, false) }

// AcceptPushed verifies and stores raw received over the push protocol
// (section 6.7). The sender is not a member, so a rejection never records a
// missed rotation, and an envelope that is merely not newer stays out of the
// rejected cache.
func (s *Store) AcceptPushed(raw []byte) error { return s.accept(raw, "", true) }

func (s *Store) accept(raw []byte, from string, pushed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.prune(now)
	hash := Hash(raw)
	for i := range s.rejected {
		r := &s.rejected[i]
		if r.hash == hash {
			if r.pushed && r.unknown && from != "" {
				// Only pushed so far: a member's relay may record a missed rotation.
				s.rejected = slices.Delete(s.rejected, i, i+1)
				break
			}
			if r.unknownSerial > 0 {
				s.record(raw, r, from, now)
			}
			return errors.New("previously rejected envelope")
		}
	}
	// Signatures first, for pushes and relays alike. Skip untrusted root
	// IDs during acceptance. An unknown signer can trigger the diagnostic
	// member-only missed-rotation check, never full payload validation.
	var m *manifest.Manifest
	var unknown uint64
	e, err := manifest.ParseManifestEnvelope(raw)
	if err == nil {
		_, err = e.RootSigners(s.state.RootKeys)
	}
	switch {
	case errors.Is(err, manifest.ErrUnknownSigner) && !pushed:
		// Only a relay may record a missed rotation; a push of an unknown
		// signer leaves its payload unread (D-21).
		if h, herr := s.header(e); herr == nil && h.ID == s.state.ID && h.Serial > s.serial() {
			unknown = h.Serial
		}
	case err == nil:
		m, _, err = e.Manifest()
	}
	if err == nil {
		payloadHash := Hash(e.Payload)
		switch {
		case m.Network.ID != s.state.ID:
			err = errors.New("foreign network id")
		case s.same(m.Network.Serial, payloadHash):
			// Another envelope of the accepted payload: not a rollback and
			// not a new commit, and kept out of the rejected cache.
			return ErrAlreadyAccepted
		case !s.newer(m.Network.Serial, payloadHash):
			if pushed {
				return ErrNotNewer
			}
			err = ErrNotNewer
		}
	}
	if err != nil {
		if len(s.rejected) == 64 {
			s.rejected = s.rejected[1:]
		}
		s.rejected = append(s.rejected, rejection{hash: hash, at: now,
			unknown: errors.Is(err, manifest.ErrUnknownSigner), unknownSerial: unknown, pushed: pushed})
		if unknown > 0 {
			s.record(raw, &s.rejected[len(s.rejected)-1], from, now)
		}
		return err
	}
	return s.commit(raw, Hash(e.Payload), m)
}

// commit writes roots, floor and envelope with one atomic replace of
// trust.json. A failed write changes nothing in memory and keeps commits of
// that serial or a lower one from writing for writeBackoff; a newer one
// still writes, so an older envelope cannot hold the node back.
func (s *Store) commit(raw []byte, payloadHash string, m *manifest.Manifest) error {
	now := s.now()
	if now.Before(s.retryAt) && m.Network.Serial <= s.failedAt {
		return fmt.Errorf("%w: %w: %v", ErrStateWrite, ErrWriteBackoff, s.failed)
	}
	stored := bytes.Clone(raw)
	next := State{V: Version, ID: s.state.ID, RootKeys: m.RootKeys, Serial: m.Network.Serial,
		PayloadHash: payloadHash, Manifest: stored}
	data, err := json.Marshal(next)
	if err == nil {
		err = s.write(filepath.Join(s.dir, "trust.json"), data, 0600)
	}
	if err != nil {
		s.retryAt, s.failedAt, s.failed = now.Add(writeBackoff), m.Network.Serial, err
		return fmt.Errorf("%w: %v", ErrStateWrite, err)
	}
	s.retryAt, s.failedAt, s.failed = time.Time{}, 0, nil
	next.Manifest = nil
	s.state = next
	s.current, s.raw = m, stored
	// Signatures rejected under an old trust set may now verify, and a
	// rotation still missed must be fetched again to be recorded again
	// (commit clears the record).
	s.rejected = slices.DeleteFunc(s.rejected, func(r rejection) bool { return r.unknown })
	// Any accepted manifest is newer than the serial the record was made
	// at and comes from the current roots, so the node is not stuck there
	// any more. Comparing with the recorded serial would let a member keep
	// a record forever by relaying its own envelope with serial 2^64-1. A
	// rotation still missed is recorded again on the next relay.
	s.missed = nil
	return nil
}
