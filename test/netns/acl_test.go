//go:build linux && netns

package netns

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/crypto/ssh"
)

func aclFixture() (*manifest.Manifest, []string) {
	m := &manifest.Manifest{V: manifest.Version, Network: manifest.Network{ID: "a1b2c3", Serial: 1, BaseDomain: "lab.test"}, ACL: []manifest.Rule{{From: []string{"client"}, To: []string{"server"}, Ports: []string{"tcp/2201", "tcp/2202"}}}}
	var ips []string
	for i, name := range []string{"server", "client", "root"} {
		var seed [32]byte
		seed[0] = byte(i)
		identity, err := keys.NewMLDSA65Identity(seed[:])
		if err != nil {
			panic(err)
		}
		if name == "root" {
			m.RootKeys = []keys.RootID{identity.RootID()}
			continue
		}
		m.Nodes = append(m.Nodes, manifest.Node{Name: name, Key: identity.IDHex()})
		a, _ := manifest.NodeAddr("a1b2c3", identity.NodeBytes())
		ips = append(ips, a.String())
	}
	return m, ips
}

func TestACLRevocation(t *testing.T) {
	mode := os.Getenv("YGGTAIL_ACL_TEST_ROLE")
	m, ips := aclFixture()
	if mode == "server" {
		aclSSHServer(t, m, ips)
		return
	}
	if mode == "client" {
		aclSSHClient(t, ips)
		return
	}
	srv := "yt-acl-server-" + strconv.Itoa(os.Getpid())
	client := "yt-acl-client-" + strconv.Itoa(os.Getpid())
	for _, ns := range []string{srv, client} {
		run(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { run(t, "ip", "netns", "delete", ns) })
	}
	run(t, "ip", "-n", srv, "link", "add", "mesh0", "type", "veth", "peer", "name", "mesh0", "netns", client)
	macs := []string{"02:00:00:00:01:01", "02:00:00:00:01:02"}
	for i, ns := range []string{srv, client} {
		run(t, "ip", "-n", ns, "link", "set", "dev", "mesh0", "address", macs[i], "up")
		run(t, "ip", "-n", ns, "addr", "add", ips[i]+"/32", "dev", "mesh0", "nodad")
		run(t, "ip", "-n", ns, "-6", "neigh", "replace", ips[1-i], "lladdr", macs[1-i], "nud", "permanent", "dev", "mesh0")
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	server := exec.Command("ip", "netns", "exec", srv, bin, "-test.run", "^TestACLRevocation$", "-test.timeout", "25s")
	server.Env = append(os.Environ(), "YGGTAIL_ACL_TEST_ROLE=server")
	var serverLog bytes.Buffer
	server.Stderr = &serverLog
	out, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if server.ProcessState == nil {
			_ = server.Process.Kill()
			_ = server.Wait()
		}
	}()
	scanner := bufio.NewScanner(out)
	if !scanner.Scan() || scanner.Text() != "ready" {
		lines := scanner.Text()
		for scanner.Scan() {
			lines += "\n" + scanner.Text()
		}
		_ = server.Wait()
		t.Fatalf("firewall setup: %s %s", lines, serverLog.String())
	}
	child := exec.Command("ip", "netns", "exec", client, bin, "-test.run", "^TestACLRevocation$", "-test.timeout", "20s")
	child.Env = append(os.Environ(), "YGGTAIL_ACL_TEST_ROLE=client")
	clientLog, err := child.CombinedOutput()
	if err != nil {
		t.Errorf("SSH client: %v %s", err, clientLog)
	}
	var logs []string
	for scanner.Scan() {
		logs = append(logs, scanner.Text())
	}
	if err = server.Wait(); err != nil {
		t.Fatalf("SSH server: %v %s %s", err, strings.Join(logs, "\n"), serverLog.String())
	}
}

func aclSSHServer(t *testing.T, m *manifest.Manifest, ips []string) {
	fw := acl.Firewall{ID: "a1b2c3", Interface: "mesh0", Self: m.Nodes[0].Key}
	policy, err := acl.Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = fw.Apply(nil); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := fw.Remove(); err != nil {
			t.Error(err)
		}
	}()
	if err = fw.Apply(policy); err != nil {
		t.Fatal(err)
	}
	if text, err := fw.Show(); err != nil || !strings.Contains(text, "acl[0]") {
		t.Fatal(text, err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ls := make([]net.Listener, 2)
	for i := range ls {
		ls[i], err = net.Listen("tcp6", net.JoinHostPort(ips[0], strconv.Itoa(2201+i)))
		if err != nil {
			t.Fatal(err)
		}
		defer ls[i].Close()
	}
	fmt.Println("ready")
	servers := make([]*ssh.ServerConn, 2)
	requests := make([]<-chan *ssh.Request, 2)
	for i, l := range ls {
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(12 * time.Second))
		s, _, r, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			t.Fatal(err)
		}
		servers[i], requests[i] = s, r
		req := <-r
		if req == nil || req.Type != "before" {
			t.Fatal("missing initial SSH request")
		}
		if err = req.Reply(true, nil); err != nil {
			t.Fatal(err)
		}
	}
	m.ACL[0].Ports = []string{"tcp/2202"}
	p, err := acl.Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = fw.Apply(p); err != nil {
		t.Fatal(err)
	}
	// The denied session's first post-revocation packet originates at the server.
	if _, _, err := servers[0].SendRequest("keepalive@openssh.com", false, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := servers[1].SendRequest("updated", false, nil); err != nil {
		t.Fatal(err)
	}
	req := <-requests[1]
	if req == nil || req.Type != "after" {
		t.Fatal("allowed SSH stopped")
	}
	_ = req.Reply(true, nil)
	select {
	case r := <-requests[0]:
		if r != nil {
			t.Fatalf("revoked SSH delivered %s", r.Type)
		}
	case <-time.After(1500 * time.Millisecond):
	}
}

func aclSSHClient(t *testing.T, ips []string) {
	cfg := &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 3 * time.Second}
	var clients []ssh.Conn
	var messages []<-chan *ssh.Request
	var sockets []net.Conn
	for i := range 2 {
		addr := net.JoinHostPort(ips[0], strconv.Itoa(2201+i))
		sock, err := net.DialTimeout("tcp6", addr, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		_ = sock.SetDeadline(time.Now().Add(10 * time.Second))
		conn, _, r, err := ssh.NewClientConn(sock, addr, cfg)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, conn)
		messages = append(messages, r)
		sockets = append(sockets, sock)
		if ok, _, err := conn.SendRequest("before", true, nil); err != nil || !ok {
			t.Fatalf("initial SSH: %v", err)
		}
	}
	r := <-messages[1]
	if r == nil || r.Type != "updated" {
		t.Fatal("allowed session lost")
	}
	if ok, _, err := clients[1].SendRequest("after", true, nil); err != nil || !ok {
		t.Fatal("allowed session failed", err)
	}
	_ = sockets[0].SetDeadline(time.Now().Add(time.Second))
	if ok, _, err := clients[0].SendRequest("after", true, nil); err == nil || ok {
		t.Fatal("denied session survived")
	}
	select {
	case r := <-messages[0]:
		if r != nil {
			t.Fatal("revoked server keepalive arrived")
		}
	default:
	}
}

// TestACLInterfaceBinding: the node address is reachable only through tun
// (task 7.1). mesh0 stands for tun; lan0 is a LAN neighbor and other0 the tun
// of another instance, both with a route to the node address. Without the
// table both reach it around the ACL (weak host model); with it only the
// member allowed by the ACL connects, through mesh0. An address of the node
// subnet on the LAN side (a subnet router) stays reachable from the LAN.
func TestACLInterfaceBinding(t *testing.T) {
	m, ips := aclFixture()
	id := strconv.Itoa(os.Getpid())
	srv, member := "yt-bind-srv-"+id, "yt-bind-member-"+id
	outsiders := []struct{ ns, dev, srvIP, ip string }{
		{"yt-bind-lan-" + id, "lan0", "fd99::1", "fd99::2"},
		{"yt-bind-other-" + id, "other0", "fd98::1", "fd98::2"},
	}
	for _, ns := range []string{srv, member, outsiders[0].ns, outsiders[1].ns} {
		run(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { run(t, "ip", "netns", "delete", ns) })
	}
	run(t, "ip", "-n", srv, "link", "set", "lo", "up")
	run(t, "ip", "-n", srv, "link", "add", "mesh0", "type", "veth", "peer", "name", "mesh0", "netns", member)
	// tun has no neighbor discovery and in_ygg drops it: pin the neighbors.
	macs := []string{"02:00:00:00:02:01", "02:00:00:00:02:02"}
	for i, ns := range []string{srv, member} {
		run(t, "ip", "-n", ns, "link", "set", "dev", "mesh0", "address", macs[i], "up")
		run(t, "ip", "-n", ns, "addr", "add", ips[i]+"/32", "dev", "mesh0", "nodad")
		run(t, "ip", "-n", ns, "-6", "route", "add", ips[1-i], "dev", "mesh0")
		run(t, "ip", "-n", ns, "-6", "neigh", "replace", ips[1-i], "lladdr", macs[1-i], "nud", "permanent", "dev", "mesh0")
	}
	key, _ := hex.DecodeString(m.Nodes[0].Key)
	subnet, _ := manifest.NodeSubnet("a1b2c3", key)
	lanSubnetIP := subnet.Addr().Next().String()
	for _, o := range outsiders {
		run(t, "ip", "-n", srv, "link", "add", o.dev, "type", "veth", "peer", "name", o.dev, "netns", o.ns)
		run(t, "ip", "-n", srv, "link", "set", "dev", o.dev, "up")
		run(t, "ip", "-n", srv, "addr", "add", o.srvIP+"/64", "dev", o.dev, "nodad")
		run(t, "ip", "-n", o.ns, "link", "set", "dev", o.dev, "up")
		run(t, "ip", "-n", o.ns, "addr", "add", o.ip+"/64", "dev", o.dev, "nodad")
		run(t, "ip", "-n", o.ns, "-6", "route", "add", ips[0], "via", o.srvIP, "dev", o.dev)
	}
	run(t, "ip", "-n", srv, "addr", "add", lanSubnetIP+"/64", "dev", outsiders[0].dev, "nodad")
	run(t, "ip", "-n", outsiders[0].ns, "-6", "route", "add", subnet.String(), "via", outsiders[0].srvIP, "dev", outsiders[0].dev)
	listener := exec.Command("ip", "netns", "exec", srv, "python3", "-c", `
import socket, sys
s = socket.socket(socket.AF_INET6)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", 2201))
s.listen(16)
print("ready", flush=True)
while True:
    c, _ = s.accept()
    c.sendall(b"ok")
    c.close()
`)
	out, err := listener.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = listener.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Process.Kill(); _ = listener.Wait() })
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "ready\n" {
		t.Fatalf("listener: %q", line)
	}
	reachAddr := func(ns, addr string) bool {
		cmd := exec.Command("ip", "netns", "exec", ns, "python3", "-c", `
import socket, sys
s = socket.create_connection((sys.argv[1], 2201), timeout=2)
sys.exit(0 if s.recv(2) == b"ok" else 1)
`, addr)
		return cmd.Run() == nil
	}
	reach := func(ns string) bool { return reachAddr(ns, ips[0]) }
	for _, ns := range []string{member, outsiders[0].ns, outsiders[1].ns} {
		if !reach(ns) {
			t.Fatalf("%s cannot reach the node address without a table: the bench does not model the bypass", ns)
		}
	}
	fw := acl.Firewall{ID: "a1b2c3", Interface: "mesh0", Self: m.Nodes[0].Key}
	policy, err := acl.Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*acl.Policy{nil, policy} {
		script, err := fw.Script(p)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ip", "netns", "exec", srv, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v %s", err, out)
		}
		name := "deny-all"
		if p != nil {
			name = "manifest"
		}
		for _, o := range outsiders {
			if reach(o.ns) {
				t.Errorf("%s table: %s reaches the node address through %s", name, o.ns, o.dev)
			}
		}
		if allowed := reach(member); allowed != (p != nil) {
			t.Errorf("%s table: member through tun allowed=%v", name, allowed)
		}
		if !reachAddr(outsiders[0].ns, lanSubnetIP) {
			t.Errorf("%s table: the LAN lost the subnet address %s", name, lanSubnetIP)
		}
	}
}

// TestACLForwardSpoof: with forwarding enabled (a subnet router or a Docker
// host) a LAN host must not inject packets into tun under the node's
// identity (task 18.13). mesh0 stands for tun and member for the receiving
// member, which attributes a packet to a node by its source. The LAN host
// sends from the node address, from its own LAN address and from an address
// of the node subnet; only the subnet source may reach the member, and only
// under the manifest table from a listed subnet interface: a subnet source
// from the unlisted uplink, or from any interface when none is listed, is
// dropped (D-26). Out of tun, a member's UDP packet that the ACL allows
// reaches the LAN host only under the manifest table with lan0 listed. The node address as a source towards the node
// itself is dropped too, while the plain LAN address still reaches it.
func TestACLForwardSpoof(t *testing.T) {
	m, ips := aclFixture()
	// The member may send UDP to the LAN behind the node (out of tun).
	m.ACL = append(m.ACL, manifest.Rule{From: []string{"client"}, To: []string{"subnet:server"}, Ports: []string{"udp/2301"}})
	id := strconv.Itoa(os.Getpid())
	srv, member, lan, up := "yt-spoof-srv-"+id, "yt-spoof-member-"+id, "yt-spoof-lan-"+id, "yt-spoof-up-"+id
	for _, ns := range []string{srv, member, lan, up} {
		run(t, "ip", "netns", "add", ns)
		t.Cleanup(func() { run(t, "ip", "netns", "delete", ns) })
		run(t, "ip", "-n", ns, "link", "set", "lo", "up")
	}
	run(t, "ip", "netns", "exec", srv, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	run(t, "ip", "-n", srv, "link", "add", "mesh0", "type", "veth", "peer", "name", "mesh0", "netns", member)
	macs := []string{"02:00:00:00:03:01", "02:00:00:00:03:02"}
	for i, ns := range []string{srv, member} {
		run(t, "ip", "-n", ns, "link", "set", "dev", "mesh0", "address", macs[i], "up")
		run(t, "ip", "-n", ns, "addr", "add", ips[i]+"/128", "dev", "mesh0", "nodad")
		run(t, "ip", "-n", ns, "-6", "route", "add", ips[1-i], "dev", "mesh0")
		run(t, "ip", "-n", ns, "-6", "neigh", "replace", ips[1-i], "lladdr", macs[1-i], "nud", "permanent", "dev", "mesh0")
	}
	key, _ := hex.DecodeString(m.Nodes[0].Key)
	subnet, _ := manifest.NodeSubnet("a1b2c3", key)
	routerIP := subnet.Addr().Next()
	subnetIP := routerIP.Next().String()
	// The member routes the node subnet back through the node, as ipv6rwc does.
	run(t, "ip", "-n", member, "-6", "route", "add", subnet.String(), "dev", "mesh0")
	run(t, "ip", "-n", member, "-6", "neigh", "replace", subnetIP, "lladdr", macs[0], "nud", "permanent", "dev", "mesh0")
	run(t, "ip", "-n", srv, "link", "add", "lan0", "type", "veth", "peer", "name", "lan0", "netns", lan)
	run(t, "ip", "-n", srv, "link", "set", "dev", "lan0", "up")
	run(t, "ip", "-n", lan, "link", "set", "dev", "lan0", "up")
	run(t, "ip", "-n", srv, "addr", "add", "fd99::1/64", "dev", "lan0", "nodad")
	run(t, "ip", "-n", srv, "addr", "add", routerIP.String()+"/64", "dev", "lan0", "nodad")
	run(t, "ip", "-n", lan, "addr", "add", "fd99::2/64", "dev", "lan0", "nodad")
	run(t, "ip", "-n", lan, "addr", "add", subnetIP+"/64", "dev", "lan0", "nodad")
	// Static like the mesh0 neighbors, so one probe needs no resolution.
	run(t, "ip", "-n", lan, "link", "set", "dev", "lan0", "address", "02:00:00:00:03:03")
	run(t, "ip", "-n", srv, "-6", "neigh", "replace", subnetIP, "lladdr", "02:00:00:00:03:03", "nud", "permanent", "dev", "lan0")
	// The LAN host claims the node address; nodad keeps it from defending it.
	run(t, "ip", "-n", lan, "addr", "add", ips[0]+"/128", "dev", "lan0", "nodad")
	run(t, "ip", "-n", lan, "-6", "route", "add", ips[1], "via", "fd99::1", "dev", "lan0")
	// An uplink neighbor of the router, not listed in subnet interfaces,
	// claims another subnet address (D-26).
	upSubnetIP := netip.MustParseAddr(subnetIP).Next().String()
	run(t, "ip", "-n", srv, "link", "add", "up0", "type", "veth", "peer", "name", "up0", "netns", up)
	run(t, "ip", "-n", srv, "link", "set", "dev", "up0", "up")
	run(t, "ip", "-n", up, "link", "set", "dev", "up0", "up")
	run(t, "ip", "-n", srv, "addr", "add", "fd97::1/64", "dev", "up0", "nodad")
	run(t, "ip", "-n", up, "addr", "add", "fd97::2/64", "dev", "up0", "nodad")
	run(t, "ip", "-n", up, "addr", "add", upSubnetIP+"/128", "dev", "up0", "nodad")
	run(t, "ip", "-n", up, "-6", "route", "add", ips[1], "via", "fd97::1", "dev", "up0")
	receive := func(ns, addr string) (func() string, func()) {
		cmd := exec.Command("ip", "netns", "exec", ns, "python3", "-c", `
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 2301))
print("ready", flush=True)
while True:
    data, _ = s.recvfrom(64)
    print(data.decode(), flush=True)
`, addr)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		reader := bufio.NewReader(out)
		if line, _ := reader.ReadString('\n'); line != "ready\n" {
			_ = cmd.Process.Kill()
			t.Fatalf("receiver in %s: %q", ns, line)
		}
		lines := make(chan string, 64)
		go func() {
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					close(lines)
					return
				}
				lines <- strings.TrimSpace(line)
			}
		}()
		got := func() string {
			select {
			case l, ok := <-lines:
				if ok {
					return l
				}
			case <-time.After(time.Second):
			}
			return ""
		}
		return got, func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	}
	atMember, stopMember := receive(member, ips[1])
	t.Cleanup(stopMember)
	atNode, stopNode := receive(srv, "fd99::1")
	t.Cleanup(stopNode)
	atLAN, stopLAN := receive(lan, subnetIP)
	t.Cleanup(stopLAN)
	send := func(ns, src, dst, tag string) {
		run(t, "ip", "netns", "exec", ns, "python3", "-c", `
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
s.sendto(sys.argv[3].encode(), (sys.argv[2], 2301))
`, src, dst, tag)
	}
	// arrived reports whether a datagram from src reaches dst; tags keep a
	// late datagram of an earlier probe from counting.
	probe := 0
	arrivedFrom := func(ns, src, dst string, got func() string) bool {
		probe++
		tag := strconv.Itoa(probe)
		send(ns, src, dst, tag)
		for {
			l := got()
			if l == tag {
				return true
			}
			if l == "" {
				return false
			}
		}
	}
	arrived := func(src, dst string, got func() string) bool { return arrivedFrom(lan, src, dst, got) }
	sources := []struct {
		name, ip string
		allowed  bool
	}{{"node address", ips[0], false}, {"LAN address", "fd99::2", false}, {"subnet address", subnetIP, true}}
	for _, s := range sources {
		if !arrived(s.ip, ips[1], atMember) {
			t.Fatalf("without a table the %s does not reach the member: the bench does not model forwarding", s.name)
		}
	}
	if !arrivedFrom(up, upSubnetIP, ips[1], atMember) {
		t.Fatal("without a table a subnet source from the uplink does not reach the member: the bench does not model D-26")
	}
	if !arrived(ips[0], "fd99::1", atNode) {
		t.Fatal("without a table the node does not accept its own address from the LAN: the bench does not model the spoof")
	}
	if !arrivedFrom(member, ips[1], subnetIP, atLAN) {
		t.Fatal("without a table the member does not reach the LAN behind the node: the bench does not model forwarding out of tun")
	}
	fw := acl.Firewall{ID: "a1b2c3", Interface: "mesh0", Self: m.Nodes[0].Key, SubnetInterfaces: []string{"lan0"}}
	policy, err := acl.Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	load := func(p *acl.Policy) {
		t.Helper()
		script, err := fw.Script(p)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ip", "netns", "exec", srv, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft: %v %s", err, out)
		}
	}
	for _, p := range []*acl.Policy{nil, policy} {
		load(p)
		name := "deny-all"
		if p != nil {
			name = "manifest"
		}
		for _, s := range sources {
			if got := arrived(s.ip, ips[1], atMember); got != (s.allowed && p != nil) {
				t.Errorf("%s table: %s into tun arrived=%v", name, s.name, got)
			}
		}
		if got := arrivedFrom(member, ips[1], subnetIP, atLAN); got != (p != nil) {
			t.Errorf("%s table: member to the listed LAN arrived=%v", name, got)
		}
		if arrivedFrom(up, upSubnetIP, ips[1], atMember) {
			t.Errorf("%s table: a subnet source from the unlisted uplink reached the member", name)
		}
		if arrived(ips[0], "fd99::1", atNode) {
			t.Errorf("%s table: the node accepted its own address from the LAN", name)
		}
		if !arrived("fd99::2", "fd99::1", atNode) {
			t.Errorf("%s table: the node lost ordinary LAN traffic", name)
		}
	}
	// Without subnet interfaces nothing is forwarded into tun.
	fw.SubnetInterfaces = nil
	load(policy)
	if arrived(subnetIP, ips[1], atMember) {
		t.Error("manifest table without subnet interfaces: the LAN subnet source reached the member")
	}
	if arrivedFrom(member, ips[1], subnetIP, atLAN) {
		t.Error("manifest table without subnet interfaces: a member's packet the ACL allows was forwarded to the LAN")
	}

}
