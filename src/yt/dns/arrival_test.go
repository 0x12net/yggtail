package dns

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
)

// Start fails closed when the tun interface for the arrival check cannot be
// found, and serves UDP through the arrival check. A network id without a
// prefix is refused by newZone before the prefix check, which only guards
// that order.
func TestStartFailsClosed(t *testing.T) {
	cfg := config.DNS{Enabled: true, Listen: "auto:" + freePort(t), System: "off"}
	if s, err := Start(cfg, "no-such-tun0", t.TempDir(), netip.IPv6Loopback(), fixture(), func(string) {}); err == nil {
		_ = s.Close()
		t.Fatal("started without the tun interface")
	}
	s, err := Start(cfg, "lo", t.TempDir(), netip.IPv6Loopback(), fixture(), func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	pc, ok := s.udp.PacketConn.(*arrivalConn)
	if !ok || pc.allowed != [2]int{lo.Index, lo.Index} {
		t.Fatalf("UDP is not served through the arrival check: %T", s.udp.PacketConn)
	}
}

// A datagram that arrived on an interface other than lo or tun is dropped,
// whatever its source: with firewall "none" a LAN host may send a query
// from this machine's own LAN address (D-23). Locally sent datagrams to ::1
// arrive on lo; an allowed set without lo stands for another interface.
func TestArrivalCheck(t *testing.T) {
	udp, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	c, err := newArrivalConn(udp, "lo")
	if err != nil {
		t.Fatal(err)
	}
	send := func(payload string) {
		s, err := net.DialUDP("udp6", nil, udp.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if _, err := s.Write([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	lo := c.allowed[0]
	buf := make([]byte, 64)
	for _, allowed := range [][2]int{{-1, -1}, {lo, -1}, {-1, lo}} {
		c.allowed = allowed
		want := allowed != [2]int{-1, -1}
		send("probe")
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, from, err := c.ReadFrom(buf)
		if !want {
			if err == nil {
				t.Fatalf("datagram from another interface read: %q", buf[:n])
			}
			continue
		}
		if err != nil || string(buf[:n]) != "probe" {
			t.Fatal(allowed, string(buf[:n]), err)
		}
		if _, ok := from.(*net.UDPAddr); !ok {
			t.Fatalf("source %T, the server needs *net.UDPAddr", from)
		}
	}
	if c.arrived(nil) {
		t.Fatal("datagram without the control message admitted")
	}
}

// Only addresses with a local route count as the machine's: a SYN-ACK to a
// tentative or DAD-failed address, or to one on a down interface, leaves
// the machine, so a TCP query from it could complete.
func TestRoutedAddr(t *testing.T) {
	for _, tc := range []struct {
		up    bool
		flags int
		want  bool
	}{
		{true, 0, true},
		{true, syscall.IFA_F_PERMANENT | syscall.IFA_F_NODAD, true},
		{true, syscall.IFA_F_TENTATIVE, false},
		{true, syscall.IFA_F_DADFAILED, false},
		{true, syscall.IFA_F_DADFAILED | syscall.IFA_F_TENTATIVE | syscall.IFA_F_PERMANENT, false},
		{false, 0, false},
		{false, syscall.IFA_F_PERMANENT, false},
	} {
		if got := routedAddr(tc.up, tc.flags); got != tc.want {
			t.Errorf("up %v flags %#x: %v, want %v", tc.up, tc.flags, got, tc.want)
		}
	}
}
