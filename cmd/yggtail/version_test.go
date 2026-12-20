package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVersionCommand(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var out, errout bytes.Buffer
		if code := execute(args, &out, &errout); code != 0 || out.String() != "yggtail "+buildVersion()+"\n" {
			t.Fatalf("%v = %d, %q, %q", args, code, out.String(), errout.String())
		}
	}
	var out, errout bytes.Buffer
	if code := execute([]string{"version", "--json"}, &out, &errout); code != 0 {
		t.Fatalf("version --json = %d, %s", code, errout.String())
	}
	var got struct{ Version string }
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Version != buildVersion() {
		t.Fatalf("version --json = %q, %v", out.String(), err)
	}
	if code := execute([]string{"version", "extra"}, &out, &errout); code != 2 {
		t.Fatalf("version extra = %d", code)
	}
}

// TestVersionScript runs contrib/semver/version.sh in a scratch repository:
// the highest release tag merged into HEAD wins over a nearer upstream v0.x
// tag, and the commits since it follow in git describe form.
func TestVersionScript(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found")
	}
	script, err := filepath.Abs("../../contrib/semver/version.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.org", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.org")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	version := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("sh", append([]string{script}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("version.sh: %v", err)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func() { git("commit", "--allow-empty", "-q", "-m", "c") }

	if got := version(); got != "v0.0.0" {
		t.Fatalf("outside git: %s", got)
	}
	git("init", "-q")
	commit()
	commit()
	if got, want := version(), "v0.0.0-2-g"+git("rev-parse", "--short", "HEAD"); got != want {
		t.Fatalf("no tag: %s, want %s", got, want)
	}
	git("tag", "v0.5.14")
	commit()
	if got := version(); !strings.HasPrefix(got, "v0.0.0-3-g") {
		t.Fatalf("an upstream tag alone counts as no release: %s", got)
	}
	git("tag", "v1.0.0")
	if got := version(); got != "v1.0.0" {
		t.Fatalf("on the tag: %s", got)
	}
	if got := version("--bare"); got != "1.0.0" {
		t.Fatalf("--bare: %s", got)
	}
	// An upstream sync brings a newer upstream tag, nearer than v1.0.0.
	commit()
	git("tag", "v0.5.15")
	git("tag", "v1.1.0-rc1")
	commit()
	if got, want := version(), "v1.0.0-2-g"+git("rev-parse", "--short", "HEAD"); got != want {
		t.Fatalf("nearer upstream tag: %s, want %s", got, want)
	}
	// Versions compare as versions, not as strings.
	git("tag", "v1.9.0")
	commit()
	git("tag", "v1.10.0")
	if got := version(); got != "v1.10.0" {
		t.Fatalf("highest tag: %s", got)
	}
	// A tag on another branch is not merged into HEAD.
	git("checkout", "-q", "-b", "side", "HEAD~1")
	git("tag", "v2.0.0", "v1.10.0")
	if got := version(); got != "v1.9.0" {
		t.Fatalf("unmerged tag: %s", got)
	}
}
