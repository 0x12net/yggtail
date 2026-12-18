//go:build !debug

package core

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// yggtail: without the debug build tag PPROFLISTEN starts nothing (audit
// finding S-13). The child process gets the variable before package init.
func TestNoPprofWithoutDebugTag(t *testing.T) {
	if addr := os.Getenv("YGGTAIL_PPROF_CHILD"); addr != "" {
		req, _ := http.NewRequest("GET", "http://localhost/debug/pprof/", nil)
		if _, pattern := http.DefaultServeMux.Handler(req); pattern != "" {
			t.Fatalf("pprof handler registered at %q", pattern)
		}
		time.Sleep(200 * time.Millisecond)
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			t.Fatal("pprof listener open")
		}
		return
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require_NoError(t, err)
	addr := ln.Addr().String()
	require_NoError(t, ln.Close())
	cmd := exec.Command(os.Args[0], "-test.run=^TestNoPprofWithoutDebugTag$", "-test.count=1")
	cmd.Env = append(os.Environ(), "PPROFLISTEN="+addr, "YGGTAIL_PPROF_CHILD="+addr)
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "Starting pprof") {
		t.Fatalf("child: %v\n%s", err, out)
	}
}
