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

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"golang.org/x/crypto/ssh"
)

func aclFixture() (*manifest.Manifest, []string) {
	m := &manifest.Manifest{Network: manifest.Network{ID: "3c", Serial: 1, BaseDomain: "lab.test"}, ACL: []manifest.Rule{{From: []string{"client"}, To: []string{"server"}, Ports: []string{"tcp/2201", "tcp/2202"}}}}
	var ips []string
	for i, name := range []string{"server", "client", "root"} {
		var seed [32]byte
		seed[0] = byte(i)
		k := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
		if name == "root" {
			m.RootKeys = []string{hex.EncodeToString(k)}
			continue
		}
		m.Nodes = append(m.Nodes, manifest.Node{Name: name, Key: hex.EncodeToString(k)})
		ips = append(ips, netip.AddrFrom16(*address.AddrForKeyWithPrefix([]byte{0xfd, 0x5a, 0x3c}, k)).String())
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
		run(t, "ip", "-n", ns, "addr", "add", ips[i]+"/23", "dev", "mesh0", "nodad")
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
	fw := acl.Firewall{ID: "3c", Interface: "mesh0", Self: m.Nodes[0].Key}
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
