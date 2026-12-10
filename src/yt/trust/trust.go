package trust

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// Version identifies persisted trust for ML-DSA-65 root and node IDs.
const Version = 3

type State struct {
	V        int           `json:"v"`
	ID       string        `json:"id"`
	RootKeys []keys.RootID `json:"root_keys"`
}

// Missed is the last newer manifest that a member relayed and no trusted root signed.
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
}

func Hash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func AtomicWrite(path string, data []byte, mode fs.FileMode) error {
	return statefile.Write(path, data, mode)
}

func Initialize(dir, id string, roots []keys.RootID) error {
	if !manifest.ValidID(id) {
		return errors.New("invalid network id")
	}
	if err := manifest.ValidateRoots(roots); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(State{V: Version, ID: id, RootKeys: roots})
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

func Open(dir string) (*Store, error) {
	s := &Store{dir: dir, now: time.Now}
	b, err := os.ReadFile(filepath.Join(dir, "trust.json"))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(b, &s.state); err != nil {
		return nil, err
	}
	if s.state.V != Version || !manifest.ValidID(s.state.ID) {
		return nil, errors.New("invalid trust state")
	}
	if err := manifest.ValidateRoots(s.state.RootKeys); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.signed"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	// The node verified this file when it accepted it, so its signatures are
	// not checked again: roots may have rotated away from its signer, and a
	// crash between the two writes of commit leaves the previous manifest.
	m, _, err := manifest.Decode(raw)
	if err == nil && m.Network.ID != s.state.ID {
		err = errors.New("foreign network id")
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
func (s *Store) serial() uint64 {
	if s.current != nil {
		return s.current.Network.Serial
	}
	return 0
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

// Missed returns the last missed rotation record, or nil.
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
	case errors.Is(err, manifest.ErrUnknownSigner):
		if h, herr := e.Header(); !pushed && herr == nil && h.ID == s.state.ID && h.Serial > s.serial() {
			unknown = h.Serial
		}
	case err == nil:
		m, _, err = e.Manifest()
	}
	if err == nil {
		switch {
		case m.Network.ID != s.state.ID:
			err = errors.New("foreign network id")
		case m.Network.Serial <= s.serial():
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
	return s.commit(raw, m)
}

func (s *Store) commit(raw []byte, m *manifest.Manifest) error {
	next := State{V: Version, ID: s.state.ID, RootKeys: m.RootKeys}
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := AtomicWrite(filepath.Join(s.dir, "trust.json"), data, 0600); err != nil {
		return err
	}
	// Keep memory equal to disk if the second write fails: new roots, previous manifest.
	rotated := !slices.Equal(s.state.RootKeys, next.RootKeys)
	s.state = next
	// Signatures rejected under an old trust set may now verify.
	s.rejected = slices.DeleteFunc(s.rejected, func(r rejection) bool { return r.unknown && (rotated || r.unknownSerial <= m.Network.Serial) })
	if err := AtomicWrite(filepath.Join(s.dir, "manifest.signed"), raw, 0600); err != nil {
		return err
	}
	s.current, s.raw = m, bytes.Clone(raw)
	if s.missed != nil && m.Network.Serial >= s.missed.Serial {
		s.missed = nil
	}
	return nil
}
