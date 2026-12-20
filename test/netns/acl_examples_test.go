//go:build linux && netns

package netns

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// D-30 (task 24.2): the example manifest rules of the acl package on the wire.
// The scenario lives in src/yt/acl, next to the example manifest it checks;
// the bench runs that package's test binary, from YT_ACL_TEST_BIN (docker.sh)
// or built here.
func TestACLExamplesOnWire(t *testing.T) {
	dir, _ := benchTools(t, "YGGTAIL_BIN", "yggtail")
	bin := os.Getenv("YT_ACL_TEST_BIN")
	if bin == "" {
		bin = filepath.Join(t.TempDir(), "acl.test")
		run(t, "go", "-C", filepath.Join(dir, "..", ".."), "test", "-c", "-tags", "netns", "-o", bin, "./src/yt/acl")
	}
	out, err := exec.Command(bin, "-test.v", "-test.run", "^TestACLExamplesOnWire$", "-test.timeout", "5m").CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("acl wire test: %v", err)
	}
}
