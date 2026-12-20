package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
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

// Server is the node's resolver and its connection to the machine's DNS
// (dns.system).
type Server struct {
	cfg               config.DNS
	tun, dir, id      string
	addr              netip.AddrPort
	warn              func(string)
	udp, tcp          *wire.Server
	current           atomic.Pointer[settings]
	mu                sync.Mutex
	skipped           []string
	problem           string
	logged            []string
	registered, owned bool
	cancel            context.CancelFunc
	done              chan struct{}
	health            upstreamHealth
	locals            localAddrs
}

// reclaimInterval is how often "resolv.conf" mode checks the file and
// "resolved" mode retries a failed registration.
var reclaimInterval = 30 * time.Second

// Start runs the resolver on addr and connects the machine's DNS to it.
// dir is the instance state directory; warn receives new warnings.
func Start(cfg config.DNS, tun, dir string, addr netip.Addr, m *manifest.Manifest, warn func(string)) (*Server, error) {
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
	s := &Server{cfg: cfg, tun: tun, dir: dir, id: m.Network.ID, warn: warn, addr: netip.AddrPortFrom(addr, uint16(port)), done: make(chan struct{})}
	z, err := newZone(m)
	if err != nil {
		return nil, err
	}
	tcp, err := net.ListenTCP("tcp6", net.TCPAddrFromAddrPort(s.addr))
	if err != nil {
		return nil, fmt.Errorf("DNS bind %s (choose a free dns.listen port): %w", s.addr, err)
	}
	udp, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(s.addr))
	if err != nil {
		tcp.Close()
		return nil, fmt.Errorf("DNS bind %s (choose a free dns.listen port): %w", s.addr, err)
	}
	s.current.Store(&settings{zone: z})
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
			tcp.Close()
			udp.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	s.mu.Lock()
	s.apply(z, m.Network.Nameservers)
	s.mu.Unlock()
	go func() {
		defer close(s.done)
		tick := time.NewTicker(reclaimInterval)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.mu.Lock()
				switch {
				case s.cfg.System == "resolv.conf":
					s.claim()
					s.report()
				case s.cfg.System == "resolved" && (!s.registered || s.problem != ""):
					// Until registration succeeds the network's names go to
					// the machine's other DNS: do not wait for a new manifest.
					s.register(s.current.Load().zone)
					s.report()
				}
				s.mu.Unlock()
			}
		}
	}()
	return s, nil
}

// apply installs a zone and the network's upstream list; s.mu is held.
func (s *Server) apply(z *zone, network []string) {
	var servers []string
	servers, s.skipped = upstreams(s.cfg.Nameservers, network, s.addr)
	s.health.keep(servers)
	s.current.Store(&settings{z, servers})
	switch s.cfg.System {
	case "resolved":
		s.register(z)
	case "resolv.conf":
		s.claim()
	}
	s.report()
}

func (s *Server) Update(m *manifest.Manifest) error {
	z, err := newZone(m)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apply(z, m.Network.Nameservers)
	return nil
}

func (s *Server) Close() error {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	switch {
	case s.registered:
		_, err = resolved("revert", s.tun)
	case s.cfg.System == "resolv.conf":
		err = s.release()
	}
	return errors.Join(err, s.udp.Shutdown(), s.tcp.Shutdown())
}

// warnings lists the current problems; s.mu is held.
func (s *Server) warnings() []string {
	w := slices.Clone(s.skipped)
	if s.problem != "" {
		w = append(w, s.problem)
	}
	if len(s.current.Load().servers) == 0 && s.cfg.System != "resolved" {
		w = append(w, "no upstream DNS servers: names outside the network do not resolve (set network.nameservers in the manifest or dns.nameservers)")
	}
	return w
}

// report passes the warnings that were not reported last time to s.warn.
func (s *Server) report() {
	w := s.warnings()
	for _, v := range w {
		if !slices.Contains(s.logged, v) && s.warn != nil {
			s.warn(v)
		}
	}
	s.logged = w
}

func (s *Server) Status() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	res := map[string]any{"listen": s.addr.String(), "upstreams": slices.Clone(s.current.Load().servers), "system": s.cfg.System}
	switch s.cfg.System {
	case "resolved":
		res["registered"] = s.registered
	case "resolv.conf":
		res["resolv_conf"] = s.owned
	}
	if w := s.warnings(); len(w) > 0 {
		res["warnings"] = w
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

// register routes the network's domains and reverse zones to the resolver
// in systemd-resolved; s.mu is held. default-route goes first, so no partial
// state makes tun the machine's default DNS route. A failed step reverts the
// link; if the revert fails too, registered stays set with the problem, and
// the ticker repeats the whole registration.
func (s *Server) register(z *zone) {
	s.problem = ""
	route := []string{"domain", s.tun}
	for _, d := range z.domains {
		route = append(route, "~"+d)
	}
	addr := s.addr.Addr().String()
	if s.addr.Port() != 53 {
		addr = s.addr.String()
	}
	for _, args := range [][]string{{"default-route", s.tun, "no"}, {"dns", s.tun, addr}, route} {
		if _, err := resolved(args...); err != nil {
			s.problem = fmt.Sprintf("%v; is systemd-resolved running? Otherwise set dns.system to \"resolv.conf\" or \"off\"", err)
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

// claim takes over or keeps /etc/resolv.conf, or records why it does not;
// s.mu is held.
func (s *Server) claim() {
	s.problem = ""
	c := s.current.Load()
	var reason string
	switch {
	case s.addr.Port() != 53:
		reason = "dns.listen is not on port 53, and resolv.conf cannot name a port"
	case len(c.servers) == 0:
		reason = "there are no upstream servers, so external names would stop resolving"
	default:
		orig := OriginalPath(s.dir)
		replaced, err := takeOver(ResolvConf, orig, s.id, resolvContent(s.id, orig, s.addr.Addr(), c.zone.base))
		if err == nil {
			if replaced && s.owned && s.warn != nil {
				s.warn(ResolvConf + " was rewritten by another program; saved the new content as the original and took the file over again")
			}
			s.owned = true
			return
		}
		reason = err.Error()
	}
	s.problem = fmt.Sprintf("not taking over %s: %s", ResolvConf, reason)
	if err := s.release(); err != nil {
		s.problem += "; " + err.Error()
	}
}

// release restores the original resolv.conf if the file is still the node's.
func (s *Server) release() error {
	owned := s.owned
	s.owned = false
	err := Restore(ResolvConf, OriginalPath(s.dir), s.id)
	if errors.Is(err, ErrNotOwned) {
		if owned {
			return fmt.Errorf("%s no longer carries the marker of network %s; left it alone and kept %s", ResolvConf, s.id, OriginalPath(s.dir))
		}
		return nil
	}
	return err
}

// upstreams returns the forwarding list: the local list if it is not empty,
// otherwise the network's. Entries that would loop back are skipped.
func upstreams(local, network []string, own netip.AddrPort) ([]string, []string) {
	list := network
	if len(local) > 0 {
		list = local
	}
	var result, skipped []string
	for _, value := range list {
		ap, err := netip.ParseAddrPort(value)
		if err != nil {
			ip, err := netip.ParseAddr(value)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("invalid upstream DNS server %q skipped", value))
				continue
			}
			ap = netip.AddrPortFrom(ip, 53)
		}
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		if ap == own || overlay.Contains(ap.Addr()) {
			skipped = append(skipped, fmt.Sprintf("upstream DNS server %s skipped: it is a yggtail resolver on this machine and would loop", value))
			continue
		}
		if v := ap.String(); !slices.Contains(result, v) {
			result = append(result, v)
		}
	}
	return result, skipped
}

// localTTL is how long the list of the machine's addresses is reused for
// the local-client check: a flood of foreign queries costs one listing per
// period, and an address added or removed counts as such within it.
var localTTL = 2 * time.Second

// interfaceAddrs lists the machine's addresses; a variable for tests.
var interfaceAddrs = net.InterfaceAddrs

// localAddrs caches the machine's interface addresses for localTTL, but only
// to refuse: an address the cached list lacks is refused, an address it has
// is admitted only after a fresh listing still has it. A removed address is
// thus refused at once and a new one is admitted within localTTL
// (invariant 15 fails closed).
type localAddrs struct {
	mu    sync.Mutex
	at    time.Time
	addrs map[netip.Addr]struct{}
}

func (l *localAddrs) contains(ip netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	fresh := l.addrs != nil && now.Sub(l.at) < localTTL && !now.Before(l.at)
	if fresh {
		if _, ok := l.addrs[ip]; !ok {
			return false
		}
	}
	list, err := interfaceAddrs()
	if err != nil {
		l.addrs = nil
		return false
	}
	l.addrs = make(map[netip.Addr]struct{}, len(list))
	for _, a := range list {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			l.addrs[p.Addr().WithZone("").Unmap()] = struct{}{}
		}
	}
	l.at = now
	_, ok := l.addrs[ip]
	return ok
}

// localClient reports whether remote is an address of this machine. The
// resolver's own address, the usual source, and loopback skip the interface
// listing; a foreign source is refused from the cached listing.
func (s *Server) localClient(remote net.Addr) bool {
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.WithZone("").Unmap()
	if ip == s.addr.Addr() || ip.IsLoopback() {
		return true
	}
	return s.locals.contains(ip, time.Now())
}

func (s *Server) serve(w wire.ResponseWriter, q *wire.Msg) {
	if !s.localClient(w.RemoteAddr()) {
		return
	}
	cfg := s.current.Load()
	r := cfg.zone.answer(q)
	if r == nil {
		r = forward(q, cfg.servers, &s.health)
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

// upstreamTimeout bounds one exchange with one upstream (section 13).
var upstreamTimeout = 2 * time.Second

// upstreamHold is how long an upstream that did not answer goes to the end
// of the list, so a dead first server does not add upstreamTimeout to every
// query.
var upstreamHold = 30 * time.Second

// upstreamHealth remembers which upstreams failed to answer recently.
type upstreamHealth struct {
	mu     sync.Mutex
	failed map[string]time.Time // end of the hold
}

// order returns servers with the held ones moved to the end, each part in
// list order: when every server is held, all are still tried in order.
func (h *upstreamHealth) order(servers []string, now time.Time) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, 0, len(servers))
	var held []string
	for _, addr := range servers {
		if now.Before(h.failed[addr]) {
			held = append(held, addr)
		} else {
			out = append(out, addr)
		}
	}
	return append(out, held...)
}

// report records an exchange: an error (no answer in time, or no
// connection) holds the server; any answer clears the hold.
func (h *upstreamHealth) report(addr string, answered bool, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if answered {
		delete(h.failed, addr)
		return
	}
	if h.failed == nil {
		h.failed = map[string]time.Time{}
	}
	h.failed[addr] = now.Add(upstreamHold)
}

// keep forgets the servers that left the list.
func (h *upstreamHealth) keep(servers []string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for addr := range h.failed {
		if !slices.Contains(servers, addr) {
			delete(h.failed, addr)
		}
	}
}

// forward tries the upstreams, those that answered recently first, and
// returns the first answer that is neither SERVFAIL nor REFUSED.
func forward(q *wire.Msg, servers []string, h *upstreamHealth) *wire.Msg {
	for _, addr := range h.order(servers, time.Now()) {
		ctx, cancel := context.WithTimeout(context.Background(), upstreamTimeout)
		client := &wire.Client{Net: "udp", UDPSize: 65535}
		r, _, err := client.ExchangeContext(ctx, q, addr)
		if err == nil && r.Truncated {
			client.Net = "tcp"
			r, _, err = client.ExchangeContext(ctx, q, addr)
		}
		cancel()
		h.report(addr, err == nil, time.Now())
		if err == nil && r.Rcode != wire.RcodeServerFailure && r.Rcode != wire.RcodeRefused {
			return r
		}
	}
	return new(wire.Msg).SetRcode(q, wire.RcodeServerFailure)
}
