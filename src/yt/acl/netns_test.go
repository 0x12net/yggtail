//go:build linux && netns

package acl

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestACLExamplesOnWire installs each receiver's actual nftables table and exercises
// the ten documented manifest rules. A third namespace receives forwarded traffic.
func TestACLExamplesOnWire(t *testing.T) {
	m := example()
	p, err := Compile(m)
	if err != nil {
		t.Fatal(err)
	}
	if role := os.Getenv("YT_ACL_EXAMPLE_ROLE"); role != "" {
		aclExampleWorker(t, role, p)
		return
	}
	prefix := "yt-acl-" + strconv.Itoa(os.Getpid())
	src, fw, lan := prefix+"-src", prefix+"-fw", prefix+"-lan"
	run := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %s: %v", args, out, err)
		}
	}
	for _, n := range []string{src, fw, lan} {
		run("netns", "add", n)
		t.Cleanup(func() { run("netns", "delete", n) })
		run("-n", n, "link", "set", "lo", "up")
	}
	run("-n", src, "link", "add", "wire", "type", "veth", "peer", "name", "mesh0", "netns", fw)
	run("-n", fw, "link", "add", "lan0", "type", "veth", "peer", "name", "wire", "netns", lan)
	for _, e := range [][3]string{{src, "wire", "02:00:00:10:00:01"}, {fw, "mesh0", "02:00:00:10:00:02"}, {fw, "lan0", "02:00:00:10:00:03"}, {lan, "wire", "02:00:00:10:00:04"}} {
		run("-n", e[0], "link", "set", e[1], "address", e[2], "up")
	}
	pairs := [][6]string{{src, "wire", "fd00:1::1", "fd00:1::2", "02:00:00:10:00:02", "fda1:b2c3::/32"}, {lan, "wire", "fd00:2::2", "fd00:2::1", "02:00:00:10:00:03", "fda1:b2c3::/32"}, {fw, "mesh0", "fd00:1::2", "fd00:1::1", "02:00:00:10:00:01", ""}, {fw, "lan0", "fd00:2::1", "fd00:2::2", "02:00:00:10:00:04", ""}}
	for _, e := range pairs {
		run("-n", e[0], "addr", "add", e[2]+"/64", "dev", e[1], "nodad")
		run("-n", e[0], "-6", "neigh", "replace", e[3], "lladdr", e[4], "nud", "permanent", "dev", e[1])
		if e[5] != "" {
			run("-n", e[0], "-6", "route", "add", e[5], "via", e[3], "dev", e[1])
		}
	}
	run("netns", "exec", fw, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	run("-n", fw, "-6", "route", "add", "fda1:b2c3::/32", "via", "fd00:1::1", "dev", "mesh0")
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	worker := func(n, role string, args ...string) *exec.Cmd {
		c := exec.Command("ip", "netns", "exec", n, bin, "-test.run", "^TestACLExamplesOnWire$", "-test.timeout", "6s")
		c.Env = append(os.Environ(), "YT_ACL_EXAMPLE_ROLE="+role, "YT_ACL_EXAMPLE_ARGS="+strings.Join(args, " "))
		return c
	}
	cases := [][5]string{{"ops", "nas", "udp/9000", "allow", "nas"}, {"phone", "nas", "icmp", "allow", "nas"}, {"phone", "nas", "tcp/443", "allow", "nas"}, {"laptop", "nas", "tcp/445", "allow", "nas"}, {"monitor", "router", "tcp/9100", "allow", "router"}, {"kube-one", "kube-two", "udp/1234", "allow", "kube-two"}, {"work", "builder", "tcp/3999", "allow", "builder"}, {"phone", "media", "tcp/8096", "allow", "media"}, {"laptop", "subnet:router", "tcp/7534", "allow", "router"}, {"subnet:router", "nas", "tcp/22", "allow", "nas"}, {"phone", "nas", "tcp/445", "deny", "nas"}, {"phone", "subnet:router", "tcp/7534", "deny", "router"}}
	for _, tc := range cases {
		t.Run(strings.Join(tc[:3], "_"), func(t *testing.T) {
			s, _ := p.resolve(tc[0])
			d, _ := p.resolve(tc[1])
			dstNS, dstDev := fw, "mesh0"
			if strings.HasPrefix(tc[1], "subnet:") {
				dstNS, dstDev = lan, "wire"
				run("-n", fw, "-6", "route", "add", d.String()+"/128", "via", "fd00:2::2")
				defer run("-n", fw, "-6", "route", "del", d.String()+"/128")
			}
			run("-n", src, "addr", "add", s.String()+"/128", "dev", "wire", "nodad")
			defer run("-n", src, "addr", "del", s.String()+"/128", "dev", "wire")
			run("-n", dstNS, "addr", "add", d.String()+"/128", "dev", dstDev, "nodad")
			defer run("-n", dstNS, "addr", "del", d.String()+"/128", "dev", dstDev)
			if out, err := worker(fw, "apply", tc[4]).CombinedOutput(); err != nil {
				t.Fatalf("apply: %s %v", out, err)
			}
			if tc[2] == "icmp" {
				if out, err := exec.Command("ip", "netns", "exec", src, "ping", "-6", "-n", "-c", "1", "-w", "2", "-I", s.String(), d.String()).CombinedOutput(); err != nil {
					t.Fatalf("echo: %s %v", out, err)
				}
				return
			}
			ready := t.TempDir() + "/ready"
			server := worker(dstNS, "listen", d.String(), tc[2], ready)
			if err := server.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = server.Process.Kill(); _ = server.Wait() }()
			deadline := time.Now().Add(2 * time.Second)
			for {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("listener startup timeout")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if out, err := worker(src, "query", s.String(), d.String(), tc[2], tc[3]).CombinedOutput(); err != nil {
				t.Fatalf("probe: %s %v", out, err)
			}
		})
	}
}

func aclExampleWorker(t *testing.T, role string, p *Policy) {
	args := strings.Fields(os.Getenv("YT_ACL_EXAMPLE_ARGS"))
	if role == "apply" {
		for _, n := range example().Nodes {
			if n.Name == args[0] {
				fw := Firewall{ID: "a1b2c3", Self: n.Key, Interface: "mesh0", SubnetInterfaces: []string{"lan0"}}
				if err := fw.Apply(p); err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatal("unknown owner")
	}
	index := 1
	if role == "query" {
		index = 2
	}
	proto, port, _ := strings.Cut(args[index], "/")
	if role == "listen" {
		addr := net.JoinHostPort(args[0], port)
		if proto == "tcp" {
			l, err := net.Listen("tcp6", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if err = os.WriteFile(args[2], nil, 0600); err != nil {
				t.Fatal(err)
			}
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = c.Write([]byte("k"))
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		pc, err := net.ListenPacket("udp6", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer pc.Close()
		if err = os.WriteFile(args[2], nil, 0600); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		_, from, err := pc.ReadFrom(b[:])
		if err != nil {
			t.Fatal(err)
		}
		_, err = pc.WriteTo([]byte("k"), from)
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	src := net.IP(netip.MustParseAddr(args[0]).AsSlice())
	d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: src}}
	if proto == "udp" {
		d.LocalAddr = &net.UDPAddr{IP: src}
	}
	c, err := d.Dial(proto+"6", net.JoinHostPort(args[1], port))
	if err == nil {
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if proto == "udp" {
			_, err = c.Write([]byte("q"))
		}
		if err == nil {
			var b [1]byte
			_, err = c.Read(b[:])
			if err == nil && b[0] != 'k' {
				err = fmt.Errorf("invalid echo %x", b)
			}
		}
	}
	if (err == nil) != (args[3] == "allow") {
		t.Fatalf("%s: %v", args[3], err)
	}
}
