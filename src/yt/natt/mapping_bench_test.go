//go:build linux && mappingbench

package natt

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMiniUPnPd(t *testing.T) {
	if os.Getenv("YGGTAIL_MAPPING_BENCH") != "client" {
		t.Skip("use test/router/run.sh")
	}
	want := []string{"quic://93.184.216.34:23235", "tls://93.184.216.34:23235"}
	rule := func(want bool) {
		t.Helper()
		for _, proto := range []string{"udp", "tcp"} {
			b, err := exec.Command("ip", "netns", "exec", "natA", "nft", "list", "ruleset").CombinedOutput()
			if err != nil {
				t.Fatal(string(b), err)
			}
			match := false
			for _, line := range strings.Split(string(b), "\n") {
				if strings.Contains(line, "dnat") && strings.Contains(line, "dport 23235") && (strings.Contains(line, proto+" dport") || strings.Contains(line, map[string]string{"udp": "0x11 ", "tcp": "0x6 "}[proto])) {
					match = true
				}
			}
			if match != want {
				t.Fatalf("%s existing=%v want %v\n%s", proto, match, want, b)
			}
		}
	}
	result := make(chan []string, 1)
	m := StartMappings(context.Background(), "a1b2c3", "0123456789abcdef", []string{"quic://[::]:23235", "tls://[::]:23235"}, func(a []string) { result <- a })
	done := false
	t.Cleanup(func() {
		if !done {
			_ = m.Close()
		}
	})
	select {
	case a := <-result:
		if !slices.Equal(a, want) {
			t.Fatalf("mapped %v want %v", a, want)
		}
		// The node publishes a mapping once a member has seen its external IP.
		seen := Observation{Address: netip.MustParseAddrPort("93.184.216.34:40000"), At: time.Now()}
		if c := Confirmed(a, []Observation{seen}, time.Now()); !slices.Equal(c, want) {
			t.Fatalf("published %v want %v", c, want)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("mapping deadline exceeded")
	}
	rule(true)
	// Exercise both NAT translations from a third, isolated external host.
	tcp, err := net.Listen("tcp4", "192.168.1.10:23235")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "192.168.1.10:23235")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		c, err := tcp.Accept()
		if err == nil {
			defer c.Close()
			_, _ = c.Write([]byte("ok"))
		}
	}()
	go func() {
		var b [16]byte
		_, a, err := udp.ReadFrom(b[:])
		if err == nil {
			_, _ = udp.WriteTo([]byte("ok"), a)
		}
	}()
	if b, err := exec.Command("ip", "netns", "exec", "ext", "env", "YGGTAIL_MAPPING_BENCH=wan", "/bench", "-test.run=^TestOutside$", "-test.timeout=6s").CombinedOutput(); err != nil {
		t.Fatalf("simulate external peer: %s: %v", b, err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	done = true
	rule(false)
}

func TestOutside(t *testing.T) {
	if os.Getenv("YGGTAIL_MAPPING_BENCH") != "wan" {
		t.Skip("helper for test/router/run.sh")
	}
	for _, proto := range []string{"tcp4", "udp4"} {
		c, err := net.DialTimeout(proto, "93.184.216.34:23235", 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if proto == "udp4" {
			if _, err := c.Write([]byte("ping")); err != nil {
				t.Fatal(err)
			}
		}
		var b [2]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ok" {
			t.Fatalf("%s: %q %v", proto, b, err)
		}
		c.Close()
	}
}
