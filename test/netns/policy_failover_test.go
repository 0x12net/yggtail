//go:build linux && netns

package netns

import (
	"path/filepath"
	"testing"
)

func TestPolicyWithSymmetricNATAndRelayLoss(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	run(t, filepath.Join(dir, "policy_failover.sh"), bin, t.TempDir(), "random")
}
