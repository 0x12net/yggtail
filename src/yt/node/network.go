package node

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
)

var privateMesh = netip.MustParsePrefix("fd5a::/16")
var upstreamMesh = netip.MustParsePrefix("200::/7")

func peerAllowed(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && !privateMesh.Contains(a) && !upstreamMesh.Contains(a)
}

func listenerURIs(entries []string, id byte) []string {
	if len(entries) == 0 {
		entries = []string{"::"}
	}
	var result []string
	for _, entry := range entries {
		if strings.Contains(entry, "://") {
			result = append(result, entry)
			continue
		}
		host, port, err := net.SplitHostPort(entry)
		if err != nil {
			host = entry
			port = strconv.Itoa(0x5a00 + int(id))
		}
		hp := net.JoinHostPort(host, port)
		result = append(result, "quic://"+hp, "tls://"+hp)
	}
	return result
}

func hintURI(raw string) (*url.URL, error) {
	if err := invite.ValidateURI(raw); err != nil {
		return nil, err
	}
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "wss" && u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "443")
	}
	return u, err
}

// Reject another interface's mesh route before changing host network state.
func (n *runtimeNode) checkRoute() error {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V6)
	if err != nil {
		return err
	}
	var raw [16]byte
	copy(raw[:], n.prefix)
	mesh := netip.PrefixFrom(netip.AddrFrom16(raw), 23)
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		if bits != 23 {
			continue
		}
		a, ok := netip.AddrFromSlice(r.Dst.IP)
		if ok && netip.PrefixFrom(a, bits).Masked() == mesh {
			return fmt.Errorf("network route %s already exists on interface %d", mesh, r.LinkIndex)
		}
	}
	return nil
}
func (n *runtimeNode) startTun() error {
	name := n.tunName()
	dev := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name}, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_NO_PI, NonPersist: true, Queues: 1}
	if err := netlink.LinkAdd(dev); err != nil {
		return fmt.Errorf("create tun %s: %w", name, err)
	}
	f := dev.Fds[0]
	mtu := min(n.cfg.Tun.MTU, int(n.rwc.MaxMTU()))
	addr := &netlink.Addr{IPNet: &net.IPNet{IP: n.core.Address(), Mask: net.CIDRMask(23, 128)}}
	for _, setup := range []func() error{func() error { return netlink.LinkSetMTU(dev, mtu) }, func() error { return netlink.AddrAdd(dev, addr) }, func() error { return netlink.LinkSetUp(dev) }} {
		if err := setup(); err != nil {
			f.Close()
			return err
		}
	}
	n.rwc.SetMTU(uint64(mtu))
	n.device.Store(f)
	go func() {
		p := make([]byte, 65535)
		for {
			count, err := f.Read(p)
			if err != nil {
				return
			}
			if n.device.Load() == f {
				_, _ = n.rwc.Write(p[:count])
			}
		}
	}()
	return nil
}

func (n *runtimeNode) stopTun() {
	if f := n.device.Swap(nil); f != nil {
		_ = f.Close()
	}
}
