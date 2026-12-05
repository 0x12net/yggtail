//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

// Tasks 6.20 and 6.21: joining without net publish and publishing from the bench host.
func TestManifestPush(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "push.sh"), bin, t.TempDir())
}
