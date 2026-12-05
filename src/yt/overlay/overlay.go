// Package overlay keeps the overlay address ranges out of the underlay: the
// prefixes of every yggtail network on this machine and 200::/7, the range of
// the public Yggdrasil network. A link over another overlay would loop through
// itself or leave the closed network, so these addresses are never dialed,
// advertised or used as nameservers (section 15, item 106).
package overlay

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

var upstream = netip.MustParsePrefix("200::/7")

var prefixes atomic.Pointer[[]netip.Prefix]

// Set replaces the prefixes of this machine's networks.
func Set(p []netip.Prefix) {
	p = slices.Clone(p)
	prefixes.Store(&p)
}

// Prefixes returns the prefixes of this machine's networks.
func Prefixes() []netip.Prefix {
	if p := prefixes.Load(); p != nil {
		return slices.Clone(*p)
	}
	return nil
}

// Contains reports whether a is an overlay address that must never be used as
// an underlay address.
func Contains(a netip.Addr) bool {
	a = a.Unmap()
	if upstream.Contains(a) {
		return true
	}
	if p := prefixes.Load(); p != nil {
		for _, prefix := range *p {
			if prefix.Contains(a) {
				return true
			}
		}
	}
	return false
}

// Scan returns the prefixes of all instances under the state root
// (/var/lib/yggtail), read from <root>/*/trust.json, plus the extra ids.
func Scan(root string, ids ...string) []netip.Prefix {
	entries, _ := os.ReadDir(root)
	for _, e := range entries {
		if !e.IsDir() || !manifest.ValidID(e.Name()) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, e.Name(), "trust.json"))
		if err != nil {
			continue
		}
		var st struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(b, &st) == nil && st.ID == e.Name() {
			ids = append(ids, st.ID)
		}
	}
	var result []netip.Prefix
	for _, id := range ids {
		if p, ok := manifest.NetworkPrefix(id); ok && !slices.Contains(result, p) {
			result = append(result, p)
		}
	}
	slices.SortFunc(result, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return result
}
