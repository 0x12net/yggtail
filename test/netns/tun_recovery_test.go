//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

// Task 18.16: a deleted tun interface is noticed, shown in status and rebuilt
// by the service retry; traffic over the mesh resumes.
func TestTunRecovery(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "tun_recovery.sh"), bin, t.TempDir())
}
