//go:build linux && netns

package netns

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T, command string, args ...string) string {
	t.Helper()
	out, err := exec.Command(command, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", command, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func benchTools(t *testing.T, env, name string) (dir, bin string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Fatal("the netns test bench requires root")
	}
	dir = "."
	if _, err := os.Stat("topology.sh"); os.IsNotExist(err) {
		dir = filepath.Join("test", "netns")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	bin = os.Getenv(env)
	if bin == "" {
		bin = filepath.Join(t.TempDir(), name)
		run(t, "go", "-C", filepath.Join(dir, "..", ".."), "build", "-o", bin, "./cmd/"+name)
	}
	return dir, bin
}

func TestUpstreamMesh(t *testing.T) {
	dir, bin := benchTools(t, "YGGDRASIL_BIN", "yggdrasil")
	for _, mode := range []string{"persistent", "random"} {
		t.Run(mode, func(t *testing.T) {
			prefix := "yt-" + strconv.Itoa(os.Getpid()) + "-" + mode
			script := filepath.Join(dir, "topology.sh")
			run(t, script, "up", prefix, mode)
			t.Cleanup(func() { run(t, script, "down", prefix) })
			nodes := []string{"pub1", "a1", "a2", "b1"}
			addresses := make(map[string]string)
			for _, node := range nodes {
				addresses[node] = startUpstream(t, bin, prefix+"-"+node, node == "pub1")
			}
			deadline := time.Now().Add(90 * time.Second)
			for _, src := range nodes {
				for _, dst := range nodes {
					if src == dst {
						continue
					}
					for {
						ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						out, err := exec.CommandContext(ctx, "ip", "netns", "exec", prefix+"-"+src, "ping", "-6", "-n", "-W", "1", "-c", "1", addresses[dst]).CombinedOutput()
						cancel()
						if err == nil {
							break
						}
						if time.Now().After(deadline) {
							t.Fatalf("%s cannot reach %s (%s): %v\n%s", src, dst, addresses[dst], err, out)
						}
						time.Sleep(250 * time.Millisecond)
					}
				}
			}
		})
	}
}

func startUpstream(t *testing.T, bin, ns string, public bool) string {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(run(t, bin, "-genconf", "-json")), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["AdminListen"] = "none"
	cfg["MulticastInterfaces"] = []string{}
	if public {
		cfg["Listen"] = []string{"tls://203.0.113.10:12345"}
	} else {
		cfg["Peers"] = []string{"tls://203.0.113.10:12345"}
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	address := run(t, bin, "-useconffile", path, "-address")
	if ip, err := netip.ParseAddr(address); err != nil || !ip.Is6() {
		t.Fatalf("%s returned invalid overlay address %q", ns, address)
	}
	logfile, err := os.Create(filepath.Join(dir, "node.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", ns, bin, "-useconffile", path)
	cmd.Stdout, cmd.Stderr = logfile, logfile
	err = cmd.Start()
	_ = logfile.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			log, _ := os.ReadFile(logfile.Name())
			t.Logf("%s log:\n%s", ns, log)
		}
	})
	return address
}

// TestManifestNetwork exercises the administrator and four separate node installations.
func TestManifestNetwork(t *testing.T) {
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	for _, mode := range []string{"persistent", "random"} {
		t.Run(mode, func(t *testing.T) { run(t, filepath.Join(dir, "stage1.sh"), bin, t.TempDir(), mode) })
	}
}
