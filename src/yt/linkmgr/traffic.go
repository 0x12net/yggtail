package linkmgr

import (
	"crypto/ed25519"
	"encoding/hex"
	"sync"
	"time"
)

// Traffic tracks IPv6 activity independently from manifest and endpoint messages.
// Ironwood includes control traffic in its encrypted session byte counters.
type Traffic struct {
	mu     sync.Mutex
	latest map[[ed25519.PublicKeySize]byte]time.Time
}

func (t *Traffic) Mark(key ed25519.PublicKey) {
	if len(key) != ed25519.PublicKeySize {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.latest == nil {
		t.latest = make(map[[ed25519.PublicKeySize]byte]time.Time)
	}
	t.latest[[ed25519.PublicKeySize]byte(key)] = time.Now()
}
func (t *Traffic) take() map[string]time.Time {
	t.mu.Lock()
	entries := t.latest
	t.latest = nil
	t.mu.Unlock()
	result := make(map[string]time.Time, len(entries))
	for key, last := range entries {
		result[hex.EncodeToString(key[:])] = last
	}
	return result
}
