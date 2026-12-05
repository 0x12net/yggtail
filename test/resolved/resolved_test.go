//go:build resolved

package resolved

import (
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

func command(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("resolvectl", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("resolvectl %v: %v: %s", args, err, out)
	}
	return string(out)
}
func TestResolvedModes(t *testing.T) {
	const upstream = "[fdd4:e5f6::1]:5353"
	command(t, "dns", "yt-b", upstream)
	command(t, "default-route", "yt-b", "yes")
	m := &manifest.Manifest{Network: manifest.Network{ID: "a1b2c3", BaseDomain: "host.server", Nameservers: []string{upstream}}, Nodes: []manifest.Node{{Name: "nas", Key: strings.Repeat("ca", 32), Domains: []string{"git.example.com", `re:^(wiki|docs)\.corp\.local$`, `re:^unrouted.*$`}}}}
	cfg := config.DNS{Enabled: true, Listen: "auto:5354", Nameservers: []string{"network"}}
	addr := netip.MustParseAddr("fda1:b2c3::1")
	query := func(name, link string) {
		t.Helper()
		out := command(t, "query", "--cache=no", "--legend=no", "--type=AAAA", name)
		if !strings.Contains(out, "-- link: "+link) {
			t.Fatalf("%s: expected %s, got %q", name, link, out)
		}
	}
	for _, mode := range []string{"domains", "all", "off"} {
		t.Run(mode, func(t *testing.T) {
			cfg.SystemdResolved = mode
			s, err := dns.Start(cfg, "yt-a", addr, m)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := s.Close(); err != nil {
					t.Error(err)
				}
				if got := command(t, "domain", "yt-a"); strings.Contains(got, "~") {
					t.Errorf("routes after stop: %s", got)
				}
			}()
			if mode == "off" {
				if got := command(t, "domain", "yt-a"); strings.Contains(got, "~") {
					t.Fatal(got)
				}
				return
			}
			for _, name := range []string{"nas.host.server", "x.nas.host.server", "git.example.com", "wiki.corp.local"} {
				query(name, "yt-a")
			}
			if mode == "domains" {
				query("unmatched.probe.test", "yt-b")
			} else {
				query("unmatched.probe.test", "yt-a")
				query("unrouted.probe.test", "yt-a")
			}
			replacement := m.Clone()
			replacement.Nodes[0].Domains = []string{"newsite.example.net"}
			if err := s.Update(replacement); err != nil {
				t.Fatal(err)
			}
			routes := command(t, "domain", "yt-a")
			if !strings.Contains(routes, "~newsite.example.net") || strings.Contains(routes, "~git.example.com") {
				t.Fatal(routes)
			}
			query("newsite.example.net", "yt-a")
		})
	}
}
