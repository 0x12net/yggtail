//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestNATTraversal(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	for _, mode := range []string{"persistent", "random"} {
		t.Run(mode, func(t *testing.T) { run(t, filepath.Join(dir, "stage4.sh"), bin, t.TempDir(), mode) })
	}
}
