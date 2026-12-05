//go:build resolved

package resolved

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

const upstream = "[fdd4:e5f6::1]:5353"

func command(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", name, args, err, out)
	}
	return string(out)
}
func resolvectl(t *testing.T, args ...string) string {
	t.Helper()
	return command(t, "resolvectl", args...)
}

func fixture(t *testing.T) (*manifest.Manifest, netip.Addr) {
	key := strings.Repeat("ca", 32)
	pub, err := keys.ParsePublic(key)
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := manifest.NodeAddr("a1b2c3", pub)
	return &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3", BaseDomain: "host.server", Serial: 1, Nameservers: []string{upstream}},
		Nodes: []manifest.Node{{Name: "nas", Key: key, Domains: []string{"git.example.com", "*.corp.local"}}}}, addr
}

func TestResolvedModes(t *testing.T) {
	resolvectl(t, "dns", "yt-b", upstream)
	resolvectl(t, "default-route", "yt-b", "yes")
	m, node := fixture(t)
	cfg := config.DNS{Enabled: true, Listen: "auto:5354"}
	addr := netip.MustParseAddr("fda1:b2c3::1")
	query := func(name, link string) {
		t.Helper()
		out := resolvectl(t, "query", "--cache=no", "--legend=no", "--type=AAAA", name)
		if !strings.Contains(out, "-- link: "+link) {
			t.Fatalf("%s: expected %s, got %q", name, link, out)
		}
	}
	for _, mode := range []string{"resolved", "off"} {
		t.Run(mode, func(t *testing.T) {
			cfg.System = mode
			s, err := dns.Start(cfg, "yt-a", t.TempDir(), addr, m, func(w string) { t.Log(w) })
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
				if got := resolvectl(t, "domain", "yt-a"); strings.Contains(got, "~") {
					t.Errorf("routes after stop: %s", got)
				}
			}()
			if mode == "off" {
				if got := resolvectl(t, "domain", "yt-a"); strings.Contains(got, "~") {
					t.Fatal(got)
				}
				return
			}
			routes := resolvectl(t, "domain", "yt-a")
			for _, zone := range dns.ReverseZones("a1b2c3") {
				if !strings.Contains(routes, "~"+zone) {
					t.Fatalf("reverse zone %s missing: %s", zone, routes)
				}
			}
			if strings.Contains(routes, "~.") {
				t.Fatal(routes)
			}
			for _, name := range []string{"nas.host.server", "x.nas.host.server", "git.example.com", "wiki.corp.local"} {
				query(name, "yt-a")
			}
			// Only the network's names go to the node.
			query("unmatched.probe.test", "yt-b")
			// Reverse lookups of network addresses reach the node.
			if out := command(t, "getent", "hosts", node.String()); !strings.Contains(out, "nas.host.server") {
				t.Fatalf("getent hosts %s: %q", node, out)
			}
			replacement := m.Clone()
			replacement.Nodes[0].Domains = []string{"newsite.example.net"}
			if err := s.Update(replacement); err != nil {
				t.Fatal(err)
			}
			routes = resolvectl(t, "domain", "yt-a")
			if !strings.Contains(routes, "~newsite.example.net") || strings.Contains(routes, "~git.example.com") {
				t.Fatal(routes)
			}
			query("newsite.example.net", "yt-a")
		})
	}
}

// TestResolvConfRefusals checks that "resolv.conf" mode leaves the real
// /etc/resolv.conf alone when the resolver is not on port 53 or there is no
// upstream. Takeover, reclaim and restore run on the netns bench (stage2.sh).
func TestResolvConfRefusals(t *testing.T) {
	before, err := os.ReadFile(dns.ResolvConf)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := fixture(t)
	empty := m.Clone()
	empty.Network.Nameservers = nil
	for _, tc := range []struct {
		listen, reason string
		addr           netip.Addr
		m              *manifest.Manifest
	}{
		{"auto:5399", "port 53", netip.MustParseAddr("fda1:b2c3::1"), m}, // not 5355: LLMNR of resolved
		{"auto", "no upstream", netip.MustParseAddr("fda1:b2c3::2"), empty},
	} {
		var warnings []string
		cfg := config.DNS{Enabled: true, Listen: tc.listen, System: "resolv.conf"}
		s, err := dns.Start(cfg, "yt-a", t.TempDir(), tc.addr, tc.m, func(w string) { warnings = append(warnings, w) })
		if err != nil {
			t.Fatal(err)
		}
		after, _ := os.ReadFile(dns.ResolvConf)
		status := s.Status()
		if err := s.Close(); err != nil {
			t.Error(err)
		}
		if string(after) != string(before) || status["resolv_conf"] != false {
			t.Fatalf("%s: file taken over: %q", tc.reason, after)
		}
		if !strings.Contains(strings.Join(warnings, "\n"), tc.reason) {
			t.Fatalf("%s: %v", tc.reason, warnings)
		}
	}
}
