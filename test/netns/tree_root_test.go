//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestTreeRootMembershipCatchup(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	t.Log(run(t, filepath.Join(dir, "tree_root.sh"), bin, t.TempDir()))
}
