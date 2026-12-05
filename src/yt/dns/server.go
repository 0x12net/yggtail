package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wire "github.com/miekg/dns"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
)

type settings struct {
	zone    *zone
	servers []string
}
type Server struct {
	cfg        config.DNS
	tun        string
	addr       netip.AddrPort
	udp, tcp   *wire.Server
	current    atomic.Pointer[settings]
	mu         sync.Mutex
	network    []string
	warning    string
	registered bool
	cancel     context.CancelFunc
	done       chan struct{}
}

func Start(cfg config.DNS, tun string, addr netip.Addr, m *manifest.Manifest) (*Server, error) {
	port := uint64(53)
	if cfg.Listen != "auto" {
		v, ok := strings.CutPrefix(cfg.Listen, "auto:")
		if !ok {
			return nil, errors.New("invalid DNS listen setting")
		}
		var err error
		port, err = strconv.ParseUint(v, 10, 16)
		if err != nil || port == 0 {
			return nil, errors.New("invalid DNS port")
		}
	}
	s := &Server{cfg: cfg, tun: tun, addr: netip.AddrPortFrom(addr, uint16(port)), done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	z, err := newZone(m)
	if err != nil {
		cancel()
		return nil, err
	}
	tcp, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(s.addr))
	if err != nil {
		cancel()
		return nil, fmt.Errorf("DNS bind %s (choose a free dns.listen port): %w", s.addr, err)
	}
	udp, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(s.addr))
	if err != nil {
		cancel()
		tcp.Close()
		return nil, fmt.Errorf("DNS bind %s (choose a free dns.listen port): %w", s.addr, err)
	}
	s.network = slices.Clone(m.Network.Nameservers)
	s.refresh(z)
	for _, spec := range []string{"tcp", "udp"} {
		ready := make(chan struct{})
		failed := make(chan error, 1)
		srv := &wire.Server{Handler: wire.HandlerFunc(s.serve), UDPSize: 65535, NotifyStartedFunc: func() { close(ready) }}
		if spec == "tcp" {
			srv.Listener = tcp
			s.tcp = srv
		} else {
			srv.PacketConn = udp
			s.udp = srv
		}
		go func() { failed <- srv.ActivateAndServe() }()
		select {
		case <-ready:
		case err := <-failed:
			cancel()
			tcp.Close()
			udp.Close()
			return nil, err
		}
	}
	s.register(z)
	go func() {
		defer close(s.done)
		tick := time.NewTicker(30 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.mu.Lock()
				s.refresh(s.current.Load().zone)
				s.mu.Unlock()
			}
		}
	}()
	return s, nil
}
func (s *Server) refresh(z *zone) {
	s.current.Store(&settings{z, expand(s.cfg.Nameservers, s.network, systemServers(), s.addr)})
}
func (s *Server) Update(m *manifest.Manifest) error {
	z, err := newZone(m)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.network = slices.Clone(m.Network.Nameservers)
	s.refresh(z)
	s.register(z)
	return nil
}
func (s *Server) Close() error {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.registered {
		_, err = resolved("revert", s.tun)
	}
	return errors.Join(err, s.udp.Shutdown(), s.tcp.Shutdown())
}
func (s *Server) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.current.Load()
	res := map[string]any{"listen": s.addr.String(), "upstreams": slices.Clone(c.servers), "mode": s.cfg.SystemdResolved, "registered": s.registered}
	var warnings []string
	if s.warning != "" {
		warnings = append(warnings, s.warning)
	}
	if len(c.servers) == 0 {
		warnings = append(warnings, "no upstream servers")
	}
	if s.cfg.SystemdResolved == "domains" && len(c.zone.unrouted) > 0 {
		res["unrouted_regex"] = slices.Clone(c.zone.unrouted)
	}
	if len(warnings) > 0 {
		res["warnings"] = warnings
	}
	return res
}
func resolved(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("resolvectl %s: %w (%s)", args[0], err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}
func (s *Server) register(z *zone) {
	s.warning = ""
	if s.cfg.SystemdResolved == "off" {
		return
	}
	if s.cfg.SystemdResolved == "all" {
		if text, err := resolved("domain"); err == nil {
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(line, "Link ") && !strings.Contains(line, "("+s.tun+")") && slices.Contains(strings.Fields(line), "~.") {
					s.warning = "another interface already routes all DNS queries"
					break
				}
			}
		}
	}
	route := []string{"domain", s.tun}
	for _, d := range z.domains {
		route = append(route, "~"+d)
	}
	defaultRoute := "no"
	if s.cfg.SystemdResolved == "all" {
		route = append(route, "~.")
		defaultRoute = "yes"
	}
	addr := s.addr.Addr().String()
	if s.addr.Port() != 53 {
		addr = s.addr.String()
	}
	for _, args := range [][]string{{"dns", s.tun, addr}, route, {"default-route", s.tun, defaultRoute}} {
		if _, err := resolved(args...); err != nil {
			s.warning = fmt.Sprintf("%v; for manual DNS routing set dns.systemd_resolved to off", err)
			if s.registered {
				if _, revertErr := resolved("revert", s.tun); revertErr == nil {
					s.registered = false
				}
			}
			return
		}
		s.registered = true
	}
}
func systemServers() []string {
	b, err := os.ReadFile("/run/systemd/resolve/resolv.conf")
	if errors.Is(err, os.ErrNotExist) {
		b, err = os.ReadFile("/etc/resolv.conf")
	}
	if err != nil {
		return nil
	}
	var servers []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "nameserver" {
			servers = append(servers, f[1])
		}
	}
	return servers
}

func expand(inputs, network, system []string, own netip.AddrPort) []string {
	var result []string
	for _, token := range inputs {
		entries := []string{token}
		switch token {
		case "network":
			entries = network
		case "system":
			entries = system
		}
		for _, value := range entries {
			ap, err := netip.ParseAddrPort(value)
			if err != nil {
				ip, err := netip.ParseAddr(value)
				if err != nil {
					continue
				}
				ap = netip.AddrPortFrom(ip, 53)
			}
			ip := ap.Addr().Unmap()
			ap = netip.AddrPortFrom(ip, ap.Port())
			if ap == own {
				continue
			}
			if token == "system" && (overlay.Contains(ip) || ip.String() == "127.0.0.53" || ip.String() == "127.0.0.54") {
				continue
			}
			v := ap.String()
			if !slices.Contains(result, v) {
				result = append(result, v)
			}
		}
	}
	return result
}

func localClient(remote net.Addr) bool {
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == ip {
			return true
		}
	}
	return false
}

func (s *Server) serve(w wire.ResponseWriter, q *wire.Msg) {
	if !localClient(w.RemoteAddr()) {
		return
	}
	cfg := s.current.Load()
	r := cfg.zone.answer(q)
	if r == nil {
		r = forward(q, cfg.servers)
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := uint16(wire.MinMsgSize)
		if opt := q.IsEdns0(); opt != nil {
			size = max(size, opt.UDPSize())
		}
		r.Truncate(int(size))
	}
	_ = w.WriteMsg(r)
}
func forward(q *wire.Msg, servers []string) *wire.Msg {
	for _, addr := range servers {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		client := &wire.Client{Net: "udp", UDPSize: 65535}
		r, _, err := client.ExchangeContext(ctx, q, addr)
		if err == nil && r.Truncated {
			client.Net = "tcp"
			r, _, err = client.ExchangeContext(ctx, q, addr)
		}
		cancel()
		if err == nil && r.Rcode != wire.RcodeServerFailure && r.Rcode != wire.RcodeRefused {
			return r
		}
	}
	return new(wire.Msg).SetRcode(q, wire.RcodeServerFailure)
}
