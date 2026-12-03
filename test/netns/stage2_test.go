//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestDNSAndACL(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "stage2.sh"), bin, t.TempDir())
}
