//go:build linux && netns

package netns

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestLargeManifestTransfer(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	t.Log(run(t, filepath.Join(dir, "manifest_large.sh"), bin, t.TempDir(), strconv.Itoa(manifest.MaxEnvelope)))
}
