package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPassphraseFilePermissions(t *testing.T) {
	var stderr bytes.Buffer
	c := cli{stderr: &stderr}
	path := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(path, []byte("secret phrase\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	pass, err := c.passphraseFile(path)
	if err != nil || string(pass) != "secret phrase" || stderr.Len() != 0 {
		t.Fatalf("0600: %q, %v, warning %q", pass, err, stderr.String())
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if pass, err = c.passphraseFile(path); err != nil || string(pass) != "secret phrase" || !strings.Contains(stderr.String(), "wider than 0600") {
		t.Fatalf("0644: %q, %v, warning %q", pass, err, stderr.String())
	}
}

// openPTY returns the terminal side of a new pseudo-terminal and its master.
func openPTY(t *testing.T) (tty, master *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		t.Skip("no pseudo-terminal:", err)
	}
	t.Cleanup(func() { m.Close() })
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, m
}

// A job-control stop during the prompt ends it with echo restored, instead
// of leaving the shell without echo.
func TestPromptSignalRestoresEcho(t *testing.T) {
	caught := func(sig os.Signal) bool { return slices.Contains(promptSignals, sig) }
	if !caught(syscall.SIGTSTP) || !caught(os.Interrupt) {
		t.Fatal("Ctrl-Z or Ctrl-C does not end the prompt")
	}
	// Caught SIGTTIN or SIGTTOU make a background job retry its terminal
	// call forever instead of stopping.
	if caught(syscall.SIGTTIN) || caught(syscall.SIGTTOU) {
		t.Fatal("background job-control signals caught")
	}
	tty, _ := openPTY(t)
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTSTP
	if _, err := readQuiet(tty, "Passphrase: ", signals); err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Fatalf("prompt not interrupted: %v", err)
	}
	st, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if st.Lflag&unix.ECHO == 0 {
		t.Fatal("echo left off")
	}
}

func TestPromptReadsLine(t *testing.T) {
	tty, master := openPTY(t)
	if _, err := master.WriteString("open sesame\n"); err != nil {
		t.Fatal(err)
	}
	pass, err := readQuiet(tty, "Passphrase: ", make(chan os.Signal))
	if err != nil || string(pass) != "open sesame" {
		t.Fatalf("%q, %v", pass, err)
	}
}

// A terminal this process group does not own (here: not its controlling
// terminal at all) is refused before its settings are touched.
func TestPromptNeedsForeground(t *testing.T) {
	tty, _ := openPTY(t)
	before, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	if err := foreground(tty); err == nil || !strings.Contains(err.Error(), "--passphrase-file") {
		t.Fatalf("foreground: %v", err)
	}
	after, err := unix.IoctlGetTermios(int(tty.Fd()), unix.TCGETS)
	if err != nil || after.Lflag != before.Lflag {
		t.Fatalf("terminal changed: %v", err)
	}
}
