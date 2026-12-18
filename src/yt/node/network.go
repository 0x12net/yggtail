package node

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"golang.org/x/sys/unix"
)

func peerAllowed(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	// Link-local is forbidden: core lets only interface-bound dials (multicast
	// beacons) reach it.
	return a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLinkLocalUnicast() && !overlay.Contains(a)
}

func listenerURIs(entries []string, defaultPort int) []string {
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
			port = strconv.Itoa(defaultPort)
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
	return url.Parse(raw)
}

// Reject another interface's mesh route before changing host network state.
func (n *runtimeNode) checkRoute() error {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V6)
	if err != nil {
		return err
	}
	mesh, _ := manifest.NetworkPrefix(n.id)
	for _, r := range routes {
		if r.Dst == nil {
			continue
		}
		bits, _ := r.Dst.Mask.Size()
		a, ok := netip.AddrFromSlice(r.Dst.IP)
		// The network prefix or any part of it; broader routes such as fd00::/8 are not a conflict.
		if ok && bits >= mesh.Bits() && mesh.Contains(a) {
			return fmt.Errorf("network route %s already exists on interface %d", mesh, r.LinkIndex)
		}
	}
	return nil
}
func (n *runtimeNode) startTun(policy *acl.Policy) error {
	name := n.tunName()
	dev := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name}, Mode: netlink.TUNTAP_MODE_TUN, Flags: netlink.TUNTAP_NO_PI, NonPersist: true, Queues: 1}
	if err := netlink.LinkAdd(dev); err != nil {
		return fmt.Errorf("create tun %s: %w", name, err)
	}
	f := dev.Fds[0]
	if err := n.tunCreated(dev.Name, policy); err != nil {
		f.Close()
		return fmt.Errorf("filter tun %s: %w", dev.Name, err)
	}
	mtu := min(n.cfg.Tun.MTU, int(n.rwc.MaxMTU()))
	// The point-to-point TUN has no link-layer neighbors for DAD. DNS binds
	// this manifest-derived address immediately after creation or recovery.
	addr := &netlink.Addr{Flags: unix.IFA_F_NODAD, IPNet: &net.IPNet{IP: n.core.Address(), Mask: net.CIDRMask(address.PrefixLength(), 128)}}
	for _, setup := range []func() error{func() error { return netlink.LinkSetMTU(dev, mtu) }, func() error { return netlink.AddrAdd(dev, addr) }, func() error { return netlink.LinkSetUp(dev) }} {
		if err := setup(); err != nil {
			f.Close()
			return err
		}
	}
	n.rwc.SetMTU(uint64(mtu))
	d := &tunDevice{f}
	n.device.Store(d)
	go n.readTun(d)
	return nil
}

// tunDevice is the open tun file. Its pointer identifies one device: a
// reader or writer that fails acts only while it is still the current one.
type tunDevice struct{ io.ReadWriteCloser }

// maxTunWriteFailures consecutive write errors mark the device as dead even
// when each error alone could be one of a single packet.
const maxTunWriteFailures = 64

// deadTun reports whether a write error means the device itself is gone (the
// interface was deleted or the file closed), not a refused packet.
func deadTun(err error) bool {
	for _, e := range []error{unix.EBADFD, unix.EBADF, unix.ENODEV, unix.ENXIO, unix.EIO, os.ErrClosed} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// readTun copies packets from d into the overlay until d fails or is stopped.
func (n *runtimeNode) readTun(d *tunDevice) {
	p := make([]byte, 65535)
	for {
		count, err := d.Read(p)
		if err != nil {
			n.tunFailed(d, fmt.Errorf("read: %w", err))
			return
		}
		n.packets.forward(func() {
			if n.device.Load() == d {
				_, _ = n.rwc.Write(p[:count])
			}
		})
	}
}

// tunWriter writes overlay packets to the current device and counts the
// consecutive failures of that device.
type tunWriter struct {
	dev      *tunDevice
	failures int
}

func (n *runtimeNode) writeTun(w *tunWriter, p []byte) {
	var failed error
	var dead *tunDevice
	n.packets.forward(func() {
		d := n.device.Load()
		if d == nil {
			return
		}
		if d != w.dev {
			w.dev, w.failures = d, 0
		}
		if _, err := d.Write(p); err != nil {
			w.failures++
			if deadTun(err) || w.failures >= maxTunWriteFailures {
				dead, failed = d, err
			}
			return
		}
		w.failures = 0
	})
	// Outside the packet gate: the worker closes it for policy changes.
	if dead != nil {
		n.tunFailed(dead, fmt.Errorf("write: %w", failed))
	}
}

// tunFailed closes a device that failed while still current and hands the
// failure to the service worker, which closes DNS (it listens on the tun
// address), records tun_error and rebuilds tun with its one-minute retry. A
// device closed on purpose is no longer current. It takes no lock.
func (n *runtimeNode) tunFailed(d *tunDevice, err error) {
	if !n.device.CompareAndSwap(d, nil) {
		return
	}
	_ = d.Close()
	n.tunFault.Store(&err)
	n.wakeServices()
}

// stopTun closes the current device; n.svcMu is held.
func (n *runtimeNode) stopTun() {
	if d := n.device.Swap(nil); d != nil {
		_ = d.Close()
	}
}
