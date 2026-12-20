package dns

import (
	"fmt"
	"net"

	"golang.org/x/net/ipv6"
)

// arrivalConn is the resolver's UDP socket with an arrival check: a datagram
// is read only when IPV6_PKTINFO names lo or the node's tun as its arrival
// interface. Linux reports a locally sent IPv6 datagram on the interface
// that owns the destination address (tun for the node address), and one from
// another machine on the interface it came in on, even when its source is an
// address of this machine (section 15, item 185). Other datagrams, and those
// without the control message, are dropped. It is not a *net.UDPConn, so
// miekg/dns reads it through ReadFrom and replies through WriteTo; the socket
// is bound to the node address, so replies need no source control message.
type arrivalConn struct {
	*net.UDPConn
	allowed [2]int // ifindex of lo and of tun
	oob     []byte
}

// newArrivalConn enables the interface control message on udp and admits
// datagrams that arrived on loopback or on the interface named tun.
func newArrivalConn(udp *net.UDPConn, tun string) (*arrivalConn, error) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		return nil, fmt.Errorf("DNS arrival check: %w", err)
	}
	t, err := net.InterfaceByName(tun)
	if err != nil {
		return nil, fmt.Errorf("DNS arrival check: %w", err)
	}
	if err := ipv6.NewPacketConn(udp).SetControlMessage(ipv6.FlagInterface, true); err != nil {
		return nil, fmt.Errorf("DNS arrival check: %w", err)
	}
	return &arrivalConn{UDPConn: udp, allowed: [2]int{lo.Index, t.Index}, oob: ipv6.NewControlMessage(ipv6.FlagInterface)}, nil
}

// ReadFrom returns the next datagram that arrived on lo or tun. miekg/dns
// reads from one goroutine, so the control message buffer is reused.
func (c *arrivalConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, oobn, _, from, err := c.ReadMsgUDP(b, c.oob)
		if err != nil {
			return n, from, err
		}
		if c.arrived(c.oob[:oobn]) {
			return n, from, nil
		}
	}
}

func (c *arrivalConn) arrived(oob []byte) bool {
	var cm ipv6.ControlMessage
	if err := cm.Parse(oob); err != nil || cm.IfIndex == 0 {
		return false
	}
	return cm.IfIndex == c.allowed[0] || cm.IfIndex == c.allowed[1]
}
