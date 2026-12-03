//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestBlindLAN(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "beacon.sh"), bin, t.TempDir())
}
