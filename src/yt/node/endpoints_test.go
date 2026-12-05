package node

import (
	"bytes"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/gologme/log"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func TestShowEndpoints(t *testing.T) {
	k, _ := keys.Generate()
	var out bytes.Buffer
	l := log.New(&out, "", 0)
	l.EnableLevel("info")
	l.EnableLevel("warn")
	n := &runtimeNode{self: keys.PublicHex(k), log: l}
	n.natType = "cone"
	n.showEndpoints(endpoints.Collect(nil, nil, nil, nil, nil, 23235), 1)
	if !strings.Contains(out.String(), "no endpoints yet") {
		t.Fatalf("empty set did not warn: %q", out.String())
	}
	out.Reset()
	list := endpoints.Collect([]string{"vpn.example.com:443"}, []string{"quic://[::]:23235"}, nil, []string{"quic://203.0.113.5:23235"}, []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("fd00::10")}, 23235)
	n.showEndpoints(list, 7)
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != len(list)+1 || !strings.Contains(lines[0], "endpoints changed (seq 7)") {
		t.Fatalf("unexpected log block: %q", out.String())
	}
	scopes := map[string]string{"vpn.example.com": "public", "203.0.113.5": "public", "192.168.1.10": "lan", "fd00::10": "lan"}
	for i, line := range lines[1:] {
		f := strings.Fields(line)
		u, err := url.Parse(f[0])
		if err != nil || u.Port() == "" || u.RawQuery != "key="+n.self || invite.ValidateURI(f[0]) != nil {
			t.Fatalf("not a pinned bootstrap URI: %s", f[0])
		}
		bare := *u
		bare.RawQuery = ""
		if err = invite.ValidateURI(bare.String()); err != nil || bare.String() != list[i].URI {
			t.Fatalf("%s: %v", bare.String(), err)
		}
		if f[1] != "source="+list[i].Source || f[2] != "scope="+scopes[u.Hostname()] || n.shown[i].Scope != scopes[u.Hostname()] || n.shown[i].URI != f[0] {
			t.Fatalf("unexpected line %q", line)
		}
		if (list[i].Source == "observed") != strings.HasSuffix(line, "nat=cone") {
			t.Fatalf("unexpected nat in %q", line)
		}
	}
	out.Reset()
	n.showEndpoints(list, 8)
	if out.Len() != 0 {
		t.Fatalf("unchanged set logged again: %q", out.String())
	}
	n.showEndpoints(list[1:], 9)
	if !strings.Contains(out.String(), "endpoints changed (seq 9)") {
		t.Fatal("changed set was not logged")
	}
}
