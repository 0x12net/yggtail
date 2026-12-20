package statefile

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// leftovers lists the temporary files Write left in dir.
func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var temps []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".yggtail-") {
			temps = append(temps, e.Name())
		}
	}
	return temps
}

func checkFile(t *testing.T, path, data string, mode fs.FileMode) {
	t.Helper()
	st, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() || st.Mode().Perm() != mode {
		t.Fatalf("%s: mode %v, want regular %v", path, st.Mode(), mode)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != data {
		t.Fatalf("%s: %q, want %q", path, got, data)
	}
}

// The mode is set on the file itself, so a permissive umask never widens a
// key file (invariant 3) and a restrictive one never narrows a public file.
func TestWriteCreatesWithExactMode(t *testing.T) {
	old := syscall.Umask(0)
	defer syscall.Umask(old)
	dir := t.TempDir()
	for name, mode := range map[string]fs.FileMode{"key": 0600, "resolv.conf": 0644, "shared": 0640} {
		path := filepath.Join(dir, name)
		if err := Write(path, []byte(name+"\n"), mode); err != nil {
			t.Fatal(err)
		}
		checkFile(t, path, name+"\n", mode)
	}
	syscall.Umask(0077)
	path := filepath.Join(dir, "public")
	if err := Write(path, nil, 0644); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, "", 0644)
	if temps := leftovers(t, dir); len(temps) != 0 {
		t.Fatalf("temporary files left: %v", temps)
	}
}

// Replacing a file takes the new content and the new mode: a state file
// that was world-readable becomes 0600 when it is rewritten as one.
func TestWriteReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(path, []byte("old content that is longer"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	if err := Write(path, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, "new", 0600)
	after, _ := os.Stat(path)
	if os.SameFile(before, after) {
		t.Fatal("file rewritten in place, not replaced by rename")
	}
	if temps := leftovers(t, dir); len(temps) != 0 {
		t.Fatalf("temporary files left: %v", temps)
	}
}

// A symlink at the path is replaced, never followed: the write cannot be
// redirected to a file outside the state directory.
func TestWriteDoesNotFollowSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(outside, []byte("untouched"), 0644); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node.key")
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := Write(path, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	checkFile(t, path, "secret", 0600)
	checkFile(t, outside, "untouched", 0644)
}

func TestWriteErrors(t *testing.T) {
	dir := t.TempDir()
	t.Run("missing directory", func(t *testing.T) {
		if err := Write(filepath.Join(dir, "absent", "file"), []byte("x"), 0600); err == nil {
			t.Fatal("write into a missing directory succeeded")
		}
	})
	t.Run("rename fails", func(t *testing.T) {
		// A non-empty directory at the path makes the rename fail after
		// the temporary file is complete: it must not be left behind.
		path := filepath.Join(dir, "occupied")
		if err := os.MkdirAll(filepath.Join(path, "child"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := Write(path, []byte("x"), 0600); err == nil {
			t.Fatal("replaced a directory")
		}
		if st, err := os.Stat(filepath.Join(path, "child")); err != nil || !st.IsDir() {
			t.Fatal("directory damaged")
		}
		if temps := leftovers(t, dir); len(temps) != 0 {
			t.Fatalf("temporary files left: %v", temps)
		}
	})
	t.Run("read-only directory", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permissions")
		}
		ro := filepath.Join(dir, "ro")
		if err := os.Mkdir(ro, 0700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(ro, "state")
		if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ro, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0700) })
		if err := Write(path, []byte("new"), 0600); err == nil {
			t.Fatal("write into a read-only directory succeeded")
		}
		checkFile(t, path, "old", 0600)
	})
}
