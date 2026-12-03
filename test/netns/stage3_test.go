//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestEndpointDiscovery(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "stage3.sh"), bin, t.TempDir())
}
