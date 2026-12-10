//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestHybridReceiverRestart(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	t.Log(run(t, filepath.Join(dir, "hybrid_restart.sh"), bin, t.TempDir(), "random"))
}
