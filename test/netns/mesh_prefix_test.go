//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

// D-17 (tasks 23.1, 23.2): a LAN host's Router Advertisement for a member's
// /64 and packets with a member's source neither leak mesh traffic to the
// LAN nor are accepted.
func TestMeshPrefixPinned(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "mesh_prefix.sh"), bin, t.TempDir())
}
