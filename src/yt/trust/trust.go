// Package trust maintains an instance's pinned roots and last accepted manifest.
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

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
)

type State struct {
	V        int      `json:"v"`
	ID       string   `json:"id"`
	RootKeys []string `json:"root_keys"`
	// Receipt is needed only when no signature can be verified by the new
	// roots. Bind the previous signer to the exact already accepted envelope.
	Receipt *Receipt `json:"receipt,omitempty"`
}
type Receipt struct {
	Hash   string `json:"hash"`
	Signer string `json:"signer"`
}
type rejection struct {
	hash          string
	at            time.Time
	unknownSerial uint64
}
type Store struct {
	mu       sync.Mutex
	dir      string
	state    State
	current  *manifest.Manifest
	raw      []byte
	rejected []rejection
	now      func() time.Time
}

const pending = ".manifest.pending"

func Hash(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }
func AtomicWrite(path string, data []byte, mode fs.FileMode) error {
	return statefile.Write(path, data, mode)
}

func Initialize(dir, id string, roots []string) error {
	if !manifest.ValidID(id) {
		return errors.New("invalid network id")
	}
	if err := manifest.ValidateRoots(roots); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	data, err := json.Marshal(State{V: 1, ID: id, RootKeys: roots})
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
	if s.state.V != 1 || !manifest.ValidID(s.state.ID) {
		return nil, errors.New("invalid trust state")
	}
	if err := manifest.ValidateRoots(s.state.RootKeys); err != nil {
		return nil, err
	}
	queued, err := os.ReadFile(filepath.Join(dir, pending))
	if err == nil {
		// The journal was persisted before the new roots. Either the old
		// trust still verifies it or the new trust authenticates its receipt.
		m, err := s.verifyStored(queued)
		if err != nil {
			return nil, fmt.Errorf("recover manifest: %w", err)
		}
		if err := s.commit(queued, m); err != nil {
			return nil, err
		}
		return s, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.signed"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	m, err := s.verifyStored(raw)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(m.RootKeys, s.state.RootKeys) {
		return nil, errors.New("cached manifest roots differ from trust state")
	}
	s.current, s.raw = m, raw
	return s, nil
}

func (s *Store) verifyStored(raw []byte) (*manifest.Manifest, error) {
	roots := s.state.RootKeys
	if r := s.state.Receipt; r != nil && Hash(raw) == r.Hash {
		roots = append(slices.Clone(roots), r.Signer)
	}
	m, _, err := manifest.Verify(raw, roots)
	if err != nil {
		return nil, err
	}
	if m.Network.ID != s.state.ID {
		return nil, errors.New("foreign network id")
	}
	return m, nil
}

func (s *Store) Snapshot() (State, *manifest.Manifest, []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.state
	state.RootKeys = slices.Clone(state.RootKeys)
	if state.Receipt != nil {
		r := *state.Receipt
		state.Receipt = &r
	}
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
			return true
		}
	}
	return false
}
func (s *Store) Stale() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.prune(now)
	for _, r := range s.rejected {
		if r.unknownSerial > s.serial() && now.Sub(r.at) >= 10*time.Minute {
			return true
		}
	}
	return false
}
func (s *Store) Accept(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Finish any previously interrupted publication before evaluating the next
	// serial. A failed disk operation may have already replaced trust.json.
	queued, err := os.ReadFile(filepath.Join(s.dir, pending))
	if err == nil {
		m, err := s.verifyStored(queued)
		if err != nil {
			return err
		}
		if err := s.commit(queued, m); err != nil {
			return err
		}
		if bytes.Equal(queued, raw) {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	now := s.now()
	s.prune(now)
	hash := Hash(raw)
	for _, r := range s.rejected {
		if r.hash == hash {
			return errors.New("previously rejected envelope")
		}
	}
	m, _, err := manifest.Decode(raw)
	var unknown uint64
	if err == nil {
		switch {
		case m.Network.ID != s.state.ID:
			err = errors.New("foreign network id")
		case m.Network.Serial <= s.serial():
			err = errors.New("serial must increase")
		default:
			_, _, err = manifest.Verify(raw, s.state.RootKeys)
			if errors.Is(err, manifest.ErrUnknownSigner) {
				unknown = m.Network.Serial
			}
		}
	}
	if err != nil {
		if len(s.rejected) == 64 {
			s.rejected = s.rejected[1:]
		}
		s.rejected = append(s.rejected, rejection{hash, now, unknown})
		return err
	}
	if err := AtomicWrite(filepath.Join(s.dir, pending), raw, 0600); err != nil {
		return err
	}
	return s.commit(raw, m)
}

func (s *Store) commit(raw []byte, m *manifest.Manifest) error {
	next := State{V: 1, ID: s.state.ID, RootKeys: m.RootKeys}
	env, err := manifest.ParseEnvelope(raw)
	if err != nil {
		return err
	}
	if _, err := env.Signers(manifest.ManifestContext, next.RootKeys); err != nil {
		if s.state.Receipt != nil && s.state.Receipt.Hash == Hash(raw) {
			next.Receipt = s.state.Receipt
		} else {
			signers, err := env.Signers(manifest.ManifestContext, s.state.RootKeys)
			if err != nil {
				return err
			}
			next.Receipt = &Receipt{Hash: Hash(raw), Signer: signers[0]}
		}
	}
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := AtomicWrite(filepath.Join(s.dir, "trust.json"), data, 0600); err != nil {
		return err
	}
	if err := AtomicWrite(filepath.Join(s.dir, "manifest.signed"), raw, 0600); err != nil {
		return err
	}
	rotated := !slices.Equal(s.state.RootKeys, next.RootKeys)
	s.state, s.current, s.raw = next, m, bytes.Clone(raw)
	// Signatures rejected under an old trust set may now verify.
	s.rejected = slices.DeleteFunc(s.rejected, func(r rejection) bool { return r.unknownSerial > 0 && (rotated || r.unknownSerial <= m.Network.Serial) })
	return os.Remove(filepath.Join(s.dir, pending))
}
