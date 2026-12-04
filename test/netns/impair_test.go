//go:build linux && netns

package netns

import (
	"os"
	"path/filepath"
	"testing"
)

func TestImpairedRoute(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	testbin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(run(t, filepath.Join(dir, "failover.sh"), bin, t.TempDir(), "persistent", testbin, "impair.py"))
}
