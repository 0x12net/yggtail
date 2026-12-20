package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hjson/hjson-go/v4"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func decodeAdmin(t *testing.T, raw string) any {
	t.Helper()
	var v any
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func render(t *testing.T, raw string, s shape) string {
	t.Helper()
	var b strings.Builder
	if err := display(&b, decodeAdmin(t, raw), s); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestDisplayHJSON(t *testing.T) {
	s := shape{{name: "b"}, {name: "list", list: true}, {name: "nested", sub: shape{{name: "y"}, {name: "x"}}}, {name: "items", sub: shape{{name: "name"}}}}
	raw := `{"zz":1,"aa":"text","list":null,"empty":[],"blank":"","gone":null,"b":true,
		"nested":{"x":1.5,"y":"v","extra":{"k":2,"c":3}},
		"items":[{"key":"k1","name":"one"},{"name":"two"}],"num":"123"}`
	want := `b: true
list: []
nested: {
  y: v
  x: 1.5
  extra: {
    c: 3
    k: 2
  }
}
items: [
  {
    name: one
    key: k1
  }
  {
    name: two
  }
]
aa: text
empty: []
num: "123"
zz: 1
`
	got := render(t, raw, s)
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	var back map[string]any
	if err := hjson.Unmarshal([]byte(got), &back); err != nil {
		t.Fatalf("text does not parse back: %v", err)
	}
	if back["num"] != "123" || back["zz"] != 1.0 || back["b"] != true {
		t.Fatalf("parsed back as %v", back)
	}
}

func TestDisplayRootList(t *testing.T) {
	if got := render(t, `[]`, nil); got != "[]\n" {
		t.Fatalf("empty list: %q", got)
	}
	got := render(t, `[{"name":"a"},{"name":"b"}]`, nil)
	var back []map[string]any
	if err := hjson.Unmarshal([]byte(got), &back); err != nil || len(back) != 2 || back[1]["name"] != "b" {
		t.Fatalf("list %q parsed back as %v, %v", got, back, err)
	}
}

// A string from the network (an endpoint record, a peer URI) must not reach
// the terminal with control characters in it.
func TestDisplayEscapesControlCharacters(t *testing.T) {
	got := render(t, `{"uri":"quic://h:1\u001b[2J\u009b31m","note":"a\nb"}`, nil)
	if strings.ContainsAny(got, "\x1b\u009b") {
		t.Fatalf("control character in output: %q", got)
	}
	var back map[string]any
	if err := hjson.Unmarshal([]byte(got), &back); err != nil || back["uri"] != "quic://h:1\x1b[2J\u009b31m" || back["note"] != "a\nb" {
		t.Fatalf("%q parsed back as %v, %v", got, back, err)
	}
}

// D-02: a node without domains printed "domains: <nil>", and status always
// printed an empty "acl error:".
func TestDisplayNilListsAndEmptyFields(t *testing.T) {
	nodes := render(t, `[{"name":"nas","tags":null,"domains":null}]`, views["nodes"].shape)
	if strings.Contains(nodes, "nil") || !strings.Contains(nodes, "tags: []") || !strings.Contains(nodes, "domains: []") {
		t.Fatalf("nodes:\n%s", nodes)
	}
	status := render(t, `{"state":"active","acl":"nftables","acl_error":"","missed_rotation":null,"endpoints":null}`, views["status"].shape)
	if strings.Contains(status, "acl_error") || strings.Contains(status, "missed_rotation") || !strings.Contains(status, "endpoints: []") {
		t.Fatalf("status:\n%s", status)
	}
}

const testKey = "0000000000000000000000000000000000000000000000000000000000000001"

func renderView(t *testing.T, cmd, raw string) string {
	t.Helper()
	v := decodeAdmin(t, raw)
	views[cmd].prepare(v)
	var b strings.Builder
	if err := display(&b, v, views[cmd].shape); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestStatusText(t *testing.T) {
	fp := keys.NodeFingerprint(types.NodeID{})
	raw := `{"id":"a1b2c3","serial":7,"missed_rotation":{"serial":9,"signer_fps":["aaaa"],"from":"pub1","time":"2026-12-06T10:00:00Z"},
		"state":"active","root_fps":["bbbb"],"acl":"nftables","acl_error":"",
		"dns":{"listen":"[fda1::1]:53","upstreams":["1.1.1.1:53"],"system":"resolved","registered":true},
		"endpoints":[{"uri":"quic://203.0.113.5:23235?key=ab","source":"observed","scope":"public"}],"nat":"cone","links_count":2,
		"self":{"key":"` + strings.Repeat("0", 64) + `","fp":"` + fp + `","address":"fda1::1","subnet":"fda1:1::/64","name":"laptop"},"new_field":1}`
	want := `state: active
name: laptop
address: fda1::1
subnet: fda1:1::/64
fp: ` + fp + `
id: a1b2c3
serial: 7
links_count: 2
nat: cone
endpoints: [
  {
    uri: quic://203.0.113.5:23235?key=ab
    source: observed
    scope: public
  }
]
acl: nftables
dns: {
  system: resolved
  listen: "[fda1::1]:53"
  upstreams: [
    1.1.1.1:53
  ]
  registered: true
}
root_fps: [
  bbbb
]
missed_rotation: {
  serial: 9
  from: pub1
  time: 2026-12-06T10:00:00Z
  signer_fps: [
    aaaa
  ]
}
new_field: 1
`
	if got := renderView(t, "status", raw); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	// Without a missed rotation the field is absent and dns may be a word.
	got := renderView(t, "status", `{"state":"pending","missed_rotation":null,"dns":"off","self":{"key":"`+testKey+`","name":"x"}}`)
	if got != "state: pending\nname: x\ndns: off\n" {
		t.Fatalf("got:\n%s", got)
	}
}

func TestPeersText(t *testing.T) {
	k, _ := keys.ParseNodeID(testKey)
	raw := `[{"key":"` + testKey + `","name":"pub1","uri":"quic://203.0.113.5:23235","up":true,"inbound":false,"remote_addr":"203.0.113.5:23235",
		"rx_bytes":184320,"tx_bytes":3500,"uptime":1824.4,"latency":0.0321},
		{"key":"` + testKey + `","name":"nas","uri":"tls://nas:443","up":false,"inbound":true,"remote_addr":"","rx_bytes":0,"tx_bytes":2000000,"uptime":0,"latency":0.0004567}]`
	want := `[
  {
    name: pub1
    fp: ` + keys.NodeFingerprint(k) + `
    uri: quic://203.0.113.5:23235
    up: true
    inbound: false
    remote_addr: 203.0.113.5:23235
    latency: 32ms
    uptime: 30m24s
    rx_bytes: 180 KiB
    tx_bytes: 3.4 KiB
  }
  {
    name: nas
    fp: ` + keys.NodeFingerprint(k) + `
    uri: tls://nas:443
    up: false
    inbound: true
    latency: 457µs
    uptime: 0s
    rx_bytes: 0 B
    tx_bytes: 1.9 MiB
  }
]
`
	if got := renderView(t, "peers", raw); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestNodesText(t *testing.T) {
	k, _ := keys.ParseNodeID(testKey)
	raw := `[{"address":"fda1::2","key":"` + testKey + `","name":"nas","tags":["server"],"domains":null,"has_record":true,"online":false},
		{"key":"not-a-key","name":"odd"}]`
	want := `[
  {
    name: nas
    fp: ` + keys.NodeFingerprint(k) + `
    address: fda1::2
    online: false
    has_record: true
    tags: [
      server
    ]
    domains: []
  }
  {
    name: odd
    key: not-a-key
  }
]
`
	if got := renderView(t, "nodes", raw); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestReadableValues(t *testing.T) {
	for in, want := range map[string]any{"0": "0 B", "1023": "1023 B", "1024": "1.0 KiB", "10240": "10 KiB", "1073741824": "1.0 GiB", "-1": json.Number("-1")} {
		if got := bytesText(json.Number(in)); got != want {
			t.Errorf("bytes %s: %v, want %v", in, got, want)
		}
	}
	latency := seconds(time.Microsecond)
	// The rounding step is per call: a long value first must not coarsen a
	// short one after it.
	for _, c := range []struct{ in, want string }{{"0.5", "500ms"}, {"0.0000123", "12µs"}, {"1e300", "1e300"}} {
		got := latency(json.Number(c.in))
		if fmt.Sprint(got) != c.want {
			t.Errorf("latency %s: %v, want %s", c.in, got, c.want)
		}
	}
	if got := latency("text"); got != "text" {
		t.Errorf("non-number changed: %v", got)
	}
}

// The examples in docs/usage.md section 4 are this text exactly.
func TestUsageExamples(t *testing.T) {
	const laptop, pub1, nas = "1111111111111111111111111111111111111111111111111111111111111111", "2222222222222222222222222222222222222222222222222222222222222222", "3333333333333333333333333333333333333333333333333333333333333333"
	doc, err := os.ReadFile("../../docs/usage.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ cmd, raw, want string }{
		{"status", `{"id":"a1b2c3","serial":4,"missed_rotation":null,"state":"active","root_fps":["m2pa-4kcd-x7ue-3qzf-hb2r"],
			"acl":"nftables","acl_error":"","dns":{"listen":"[fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97]:53","upstreams":["1.1.1.1:53"],"system":"resolved","registered":true},
			"endpoints":[{"uri":"quic://198.51.100.7:23235?key=` + laptop + `","source":"observed","scope":"public"},
				{"uri":"quic://192.168.1.20:23235?key=` + laptop + `","source":"local","scope":"lan"}],
			"nat":"cone","links_count":2,"version":"1.0.0",
			"self":{"key":"` + laptop + `","fp":"ceir-ceir-ceir-ceir-ceir","address":"fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97","subnet":"fda1:b2c3:1f3e:91c4::/64","name":"laptop"}}`,
			`state: active
name: laptop
address: fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97
subnet: fda1:b2c3:1f3e:91c4::/64
fp: ceir-ceir-ceir-ceir-ceir
id: a1b2c3
serial: 4
version: 1.0.0
links_count: 2
nat: cone
endpoints: [
  {
    uri: quic://198.51.100.7:23235?key=` + laptop + `
    source: observed
    scope: public
  }
  {
    uri: quic://192.168.1.20:23235?key=` + laptop + `
    source: local
    scope: lan
  }
]
acl: nftables
dns: {
  system: resolved
  listen: "[fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97]:53"
  upstreams: [
    1.1.1.1:53
  ]
  registered: true
}
root_fps: [
  m2pa-4kcd-x7ue-3qzf-hb2r
]
`},
		{"peers", `[{"key":"` + pub1 + `","name":"pub1","uri":"quic://203.0.113.5:23235?key=` + pub1 + `","up":true,"inbound":false,"remote_addr":"203.0.113.5:23235",
			"rx_bytes":184320,"tx_bytes":96256,"uptime":1824.4,"latency":0.0321},
			{"key":"` + nas + `","name":"nas","uri":"quic://198.51.100.20:41532","up":true,"inbound":true,"remote_addr":"198.51.100.20:41532",
			"rx_bytes":2411724,"tx_bytes":14848,"uptime":312.9,"latency":0.0187}]`,
			`[
  {
    name: pub1
    fp: eirc-eirc-eirc-eirc-eirc
    uri: quic://203.0.113.5:23235?key=` + pub1 + `
    up: true
    inbound: false
    remote_addr: 203.0.113.5:23235
    latency: 32ms
    uptime: 30m24s
    rx_bytes: 180 KiB
    tx_bytes: 94 KiB
  }
  {
    name: nas
    fp: gmzt-gmzt-gmzt-gmzt-gmzt
    uri: quic://198.51.100.20:41532
    up: true
    inbound: true
    remote_addr: 198.51.100.20:41532
    latency: 19ms
    uptime: 5m13s
    rx_bytes: 2.3 MiB
    tx_bytes: 14 KiB
  }
]
`},
		{"nodes", `[{"address":"fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97","key":"` + laptop + `","name":"laptop","tags":["admin"],"domains":null,"has_record":true,"online":true},
			{"address":"fda1:b2c3:a91:5c2e:4b7f:e013:28d6:91aa","key":"` + nas + `","name":"nas","tags":["server"],"domains":["files.home.lab"],"has_record":true,"online":true},
			{"address":"fda1:b2c3:3c7:d218:9e45:a6b0:1f72:c3e8","key":"` + pub1 + `","name":"pub1","tags":null,"domains":null,"has_record":false,"online":false}]`,
			`[
  {
    name: laptop
    fp: ceir-ceir-ceir-ceir-ceir
    address: fda1:b2c3:f3e:91c4:7a2d:5b18:c6e0:4d97
    online: true
    has_record: true
    tags: [
      admin
    ]
    domains: []
  }
  {
    name: nas
    fp: gmzt-gmzt-gmzt-gmzt-gmzt
    address: fda1:b2c3:a91:5c2e:4b7f:e013:28d6:91aa
    online: true
    has_record: true
    tags: [
      server
    ]
    domains: [
      files.home.lab
    ]
  }
  {
    name: pub1
    fp: eirc-eirc-eirc-eirc-eirc
    address: fda1:b2c3:3c7:d218:9e45:a6b0:1f72:c3e8
    online: false
    has_record: false
    tags: []
    domains: []
  }
]
`},
	} {
		got := renderView(t, c.cmd, c.raw)
		if got != c.want {
			t.Errorf("%s got:\n%s\nwant:\n%s", c.cmd, got, c.want)
		}
		if !strings.Contains(string(doc), "```hjson\n"+c.want+"```\n") {
			t.Errorf("docs/usage.md has no example of %s output matching the CLI", c.cmd)
		}
	}
}
