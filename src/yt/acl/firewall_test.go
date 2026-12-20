package acl

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// fakeNft stands in for nft(8) through Firewall.Exec: a load (`-f -`)
// answers with the echo of the transaction, a listing with the kernel dump.
type fakeNft struct {
	calls   [][]string
	inputs  []string
	echo    string
	dump    string
	loadErr error
	dumpErr error
}

func (f *fakeNft) exec(input string, args ...string) (string, error) {
	f.calls = append(f.calls, args)
	f.inputs = append(f.inputs, input)
	switch {
	case slices.Contains(args, "-f"):
		return f.echo, f.loadErr
	case slices.Contains(args, "list"):
		return f.dump, f.dumpErr
	}
	return "", nil
}

// tableJSON returns the echo of a transaction and the matching kernel
// listing for a minimal table of instance a1b2c3 (see
// TestInstalledTableIdentity for the two shapes).
func tableJSON() (echo, dump string) {
	const table = `{"table":{"family":"inet","name":"yggtail_a1b2c3","handle":3}}`
	const chain = `{"chain":{"family":"inet","table":"yggtail_a1b2c3","name":"input","handle":1,"policy":"accept"}}`
	const rule = `{"rule":{"family":"inet","chain":"input","table":"yggtail_a1b2c3","handle":9,"expr":[{"drop":null}]}}`
	echo = `{"nftables":[{"delete":` + table + `},{"add":` + table + `},{"add":` + chain + `},{"add":` + rule + `}]}`
	dump = `{"nftables":[{"metainfo":{"version":"1.0.9"}},` + table + `,` + chain + `,` + rule + `]}`
	return echo, dump
}

type revokeLog struct {
	filters []netlink.CustomConntrackFilter
	err     error
}

func (r *revokeLog) revoke(f netlink.CustomConntrackFilter) error {
	r.filters = append(r.filters, f)
	return r.err
}

func testFirewall(t *testing.T) (*Firewall, *fakeNft, *revokeLog, *Policy) {
	t.Helper()
	m := example()
	p, err := Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	echo, dump := tableJSON()
	nft := &fakeNft{echo: echo, dump: dump}
	rl := &revokeLog{}
	fw := &Firewall{ID: m.Network.ID, Interface: "yggtail-a1b2c3", Self: m.Nodes[0].Key, DNSPort: 5353, Exec: nft.exec, Revoke: rl.revoke}
	return fw, nft, rl, p
}

func flow(p *Policy, src, dst string, port uint16) *netlink.ConntrackFlow {
	s, _ := p.resolve(src)
	d, _ := p.resolve(dst)
	return &netlink.ConntrackFlow{Forward: netlink.IPTuple{SrcIP: net.IP(s.AsSlice()), DstIP: net.IP(d.AsSlice()), Protocol: 6, DstPort: port}}
}

// Apply loads the script as one transaction with echo, verifies the
// echo against the kernel listing, keeps the digest for Verify and only
// then revokes the flows the new policy denies (invariant 28).
func TestApply(t *testing.T) {
	fw, nft, rl, p := testFirewall(t)
	if err := fw.Apply(p); err != nil {
		t.Fatal(err)
	}
	want, _ := fw.Script(p)
	if len(nft.calls) != 2 {
		t.Fatalf("nft calls %v", nft.calls)
	}
	if got := strings.Join(nft.calls[0], " "); got != "-s -a -n -j -e -f -" || nft.inputs[0] != want {
		t.Fatalf("load: nft %s with script %v", got, nft.inputs[0] == want)
	}
	if got := strings.Join(nft.calls[1], " "); got != "-s -n -a -j list table inet yggtail_a1b2c3" || nft.inputs[1] != "" {
		t.Fatalf("listing: nft %s", got)
	}
	if len(rl.filters) != 1 {
		t.Fatalf("revoked %d times", len(rl.filters))
	}
	r := rl.filters[0]
	if r.MatchConntrackFlow(flow(p, "phone", "nas", 22)) {
		t.Fatal("allowed flow revoked")
	}
	if !r.MatchConntrackFlow(flow(p, "phone", "nas", 445)) || !r.MatchConntrackFlow(flow(p, "ops", "nas", 5353)) {
		t.Fatal("denied or resolver flow kept")
	}
	if err := fw.Verify(); err != nil {
		t.Fatalf("verify after apply: %v", err)
	}
	if got := strings.Join(nft.calls[2], " "); got != "-s -n -a -j list table inet yggtail_a1b2c3" {
		t.Fatalf("verify: nft %s", got)
	}
}

// Under the deny-all table every flow from the network to the node is
// revoked, also one the manifest ACL would allow.
func TestApplyDenyAllRevokesEverything(t *testing.T) {
	fw, nft, rl, p := testFirewall(t)
	if err := fw.Apply(nil); err != nil {
		t.Fatal(err)
	}
	if want, _ := fw.Script(nil); nft.inputs[0] != want {
		t.Fatal("deny-all script not loaded")
	}
	if len(rl.filters) != 1 || !rl.filters[0].MatchConntrackFlow(flow(p, "ops", "nas", 22)) {
		t.Fatal("allowed flow kept under deny-all")
	}
	if rl.filters[0].MatchConntrackFlow(flow(p, "ops", "laptop", 22)) {
		t.Fatal("flow to another node revoked")
	}
}

// Every failure of Apply is returned, and a failure before the table is
// verified neither revokes nor changes the digest Verify compares against.
func TestApplyErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		setup     func(*Firewall, *fakeNft, *revokeLog)
		policy    bool
		calls     int
		revoked   bool
		errSubstr string
	}{
		{"load fails", func(_ *Firewall, n *fakeNft, _ *revokeLog) { n.loadErr = errors.New("syntax") }, true, 1, false, "syntax"},
		{"listing fails", func(_ *Firewall, n *fakeNft, _ *revokeLog) { n.dumpErr = errors.New("no table") }, true, 2, false, "no table"},
		{"table changed before verification", func(_ *Firewall, n *fakeNft, _ *revokeLog) {
			n.dump = strings.Replace(n.dump, `"drop":null`, `"accept":null`, 1)
		}, true, 2, false, "changed before verification"},
		{"unreadable echo", func(_ *Firewall, n *fakeNft, _ *revokeLog) { n.echo = "garbage" }, true, 2, false, "read nft table"},
		{"revocation fails", func(_ *Firewall, _ *fakeNft, r *revokeLog) { r.err = errors.New("netlink") }, true, 2, true, "revoke conntrack: netlink"},
		{"foreign policy", func(f *Firewall, _ *fakeNft, _ *revokeLog) { f.ID = "d4e5f6" }, true, 0, false, "foreign ACL policy"},
		{"invalid interface", func(f *Firewall, _ *fakeNft, _ *revokeLog) { f.Interface = "tun*" }, false, 0, false, "invalid tun interface"},
		{"invalid key", func(f *Firewall, _ *fakeNft, _ *revokeLog) { f.Self = "00" }, false, 0, false, "invalid node public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fw, nft, rl, p := testFirewall(t)
			if err := fw.Apply(nil); err != nil {
				t.Fatal(err)
			}
			installed := fw.digest
			nft.calls, rl.filters = nil, nil
			tc.setup(fw, nft, rl)
			if !tc.policy {
				p = nil
			}
			err := fw.Apply(p)
			if err == nil || !strings.Contains(err.Error(), tc.errSubstr) {
				t.Fatalf("error %v, want %q", err, tc.errSubstr)
			}
			if len(nft.calls) != tc.calls || (len(rl.filters) > 0) != tc.revoked {
				t.Fatalf("nft calls %v, revoked %d", nft.calls, len(rl.filters))
			}
			if !tc.revoked && fw.digest != installed {
				t.Fatal("digest replaced by a failed apply")
			}
		})
	}
}

// Verify compares the stateless listing with the one saved by Apply: an
// nftables upgrade passes, any change of the table or a failed listing is
// drift (invariant 6).
func TestVerify(t *testing.T) {
	fw, nft, _, p := testFirewall(t)
	if err := fw.Verify(); err == nil {
		t.Fatal("verified a table that was never installed")
	}
	if err := fw.Apply(p); err != nil {
		t.Fatal(err)
	}
	installed := nft.dump
	nft.dump = strings.Replace(installed, "1.0.9", "1.1.1", 1)
	if err := fw.Verify(); err != nil {
		t.Fatalf("nft upgrade reads as drift: %v", err)
	}
	for name, dump := range map[string]string{
		"rule changed":  strings.Replace(installed, `"drop":null`, `"accept":null`, 1),
		"table deleted": "",
		"recreated":     strings.Replace(installed, `"handle":3`, `"handle":4`, 1),
	} {
		nft.dump = dump
		if err := fw.Verify(); err == nil {
			t.Errorf("%s: not detected", name)
		}
	}
	nft.dump, nft.dumpErr = installed, errors.New("nft failed")
	if err := fw.Verify(); err == nil || err.Error() != "nft failed" {
		t.Fatalf("listing error %v", err)
	}
}

func TestRemoveAndShow(t *testing.T) {
	fw, nft, _, _ := testFirewall(t)
	nft.dump = "table inet yggtail_a1b2c3 {}"
	if err := fw.Remove(); err != nil {
		t.Fatal(err)
	}
	out, err := fw.Show()
	if err != nil || out != nft.dump {
		t.Fatalf("show %q %v", out, err)
	}
	want := []string{"delete table inet yggtail_a1b2c3", "list table inet yggtail_a1b2c3"}
	for i, args := range nft.calls {
		if strings.Join(args, " ") != want[i] {
			t.Fatalf("call %d: nft %v", i, args)
		}
	}
	nft.calls = nil
	fw.ID = "../x"
	if err := fw.Remove(); err == nil {
		t.Fatal("removed a table of an invalid id")
	}
	if _, err := fw.Show(); err == nil {
		t.Fatal("listed a table of an invalid id")
	}
	if len(nft.calls) != 0 {
		t.Fatalf("nft ran for an invalid id: %v", nft.calls)
	}
}

// fakeBinary puts an executable `nft` shell script first in PATH.
func fakeBinary(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nft"), []byte("#!/bin/sh\n"+script), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return dir
}

// Without Exec the firewall runs nft(8): the script arrives on a seekable
// stdin (nft 1.0.x reads it twice), and a failure reports the arguments and
// the output of nft.
func TestNftBinary(t *testing.T) {
	dir := fakeBinary(t, `dir=$(dirname "$0")
echo "$@" >> "$dir/args"
if [ "$1" = "fail" ]; then echo "Error: syntax error" >&2; exit 1; fi
if [ "$3" = "-f" ]; then
	[ -p /dev/stdin ] && { echo "stdin is a pipe" >&2; exit 2; }
	cat > "$dir/stdin"
	cat "$dir/stdin" > "$dir/again"
	exec cat "$dir/stdin"
fi
echo listing
`)
	fw := Firewall{ID: "a1b2c3"}
	out, err := fw.nft("table inet t {}\n", "-j", "-e", "-f", "-")
	if err != nil || out != "table inet t {}\n" {
		t.Fatalf("load: %q %v", out, err)
	}
	if out, err := fw.Show(); err != nil || out != "listing\n" {
		t.Fatalf("show: %q %v", out, err)
	}
	_, err = fw.nft("", "fail", "now")
	if err == nil || !strings.Contains(err.Error(), "nft fail now") || !strings.Contains(err.Error(), "Error: syntax error") {
		t.Fatalf("failure: %v", err)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if string(args) != "-j -e -f -\nlist table inet yggtail_a1b2c3\nfail now\n" {
		t.Fatalf("arguments %q", args)
	}
}

// WatchTables reports events of its own table, reports a lost monitor once
// until it delivered a line again, requests verification after every loss
// and returns on cancellation without a warning.
func TestWatchTables(t *testing.T) {
	old := monitorRetry
	monitorRetry = 10 * time.Millisecond
	t.Cleanup(func() { monitorRetry = old })
	dir := fakeBinary(t, `dir=$(dirname "$0")
echo "$@" > "$dir/args"
n=$(cat "$dir/count" 2>/dev/null || echo 0)
n=$((n+1))
echo $n > "$dir/count"
case $n in
1|2) exit 1;;
3) echo "add table inet yggtail_a1b2c3"; exit 0;;
*) echo "add table inet yggtail_d4e5f6"
	while [ ! -f "$dir/go" ]; do sleep 0.01; done
	echo "delete table inet yggtail_a1b2c3"; exec sleep 60;;
esac
`)
	var mu sync.Mutex
	var warnings []string
	warn := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		warnings = append(warnings, err.Error())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	changed := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		WatchTables(ctx, "a1b2c3", changed, warn)
		close(done)
	}()
	// Runs 1 to 3 notify before run 4 starts and writes its count.
	deadline := time.Now().Add(10 * time.Second)
	for {
		count, _ := os.ReadFile(filepath.Join(dir, "count"))
		if strings.TrimSpace(string(count)) == "4" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("monitor runs %q", count)
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case <-changed:
	default:
		t.Fatal("no notification for monitor loss or table event")
	}
	// The fourth monitor stays up; the event of another instance is
	// ignored and the deletion of this table is reported.
	time.Sleep(100 * time.Millisecond)
	select {
	case <-changed:
		t.Fatal("notified for another instance's table")
	default:
	}
	if err := os.WriteFile(filepath.Join(dir, "go"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	select {
	case <-changed:
	case <-time.After(10 * time.Second):
		t.Fatal("no notification for the table event")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("WatchTables did not return after cancellation")
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	if string(args) != "monitor tables\n" {
		t.Fatalf("arguments %q", args)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(warnings) != 2 || !strings.Contains(warnings[0], "exit status 1") || !strings.Contains(warnings[1], "unexpected end of event stream") {
		t.Fatalf("warnings %q", warnings)
	}
}
