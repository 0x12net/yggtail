package node

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/natt"
)

type nonceRequest struct {
	Nonce  uint64
	Expiry time.Time
}
type observedRequest struct {
	nonceRequest
	received bool
}

// natState is the NAT traversal state. natContext, mapping and
// mappingChanges are set once by initNAT before any reader starts, and
// natWorkers counts the probe and non-QUIC reader goroutines; n.mu guards
// the rest.
type natState struct {
	natWorkers      sync.WaitGroup
	natContext      context.Context
	mapping         *natt.Mappings
	mappingChanges  chan []string // buffered 1: the latest mapped endpoints for the tick
	mapped          []string
	confirmedMapped []string // mapped endpoints whose IP a member observed (package natt)
	observations    map[string][]natt.Observation
	expected        map[string]observedRequest
	nextObserved    time.Time
	offersSent      map[string]nonceRequest
	punchRetry      map[string]time.Time
	punchDelay      map[string]time.Duration
	punchActive     map[string]bool
	natType         string
	observedURIs    []string
	candidates      []netip.AddrPort
	lastIssued      time.Time
}

func nonce() uint64 { var b [8]byte; _, _ = rand.Read(b[:]); return binary.BigEndian.Uint64(b[:]) }
func (n *runtimeNode) initNAT(ctx context.Context) {
	n.natContext = ctx
	n.natType = "unknown"
	n.observations = map[string][]natt.Observation{}
	n.expected = map[string]observedRequest{}
	n.offersSent = map[string]nonceRequest{}
	n.punchRetry = map[string]time.Time{}
	n.punchDelay = map[string]time.Duration{}
	n.punchActive = map[string]bool{}
	n.mappingChanges = make(chan []string, 1)
	if n.cfg.NAT.UPnP {
		n.mapping = natt.StartMappings(ctx, n.id, n.self, listenerURIs(n.cfg.Listen, manifest.DefaultPort(n.id)), func(a []string) {
			select {
			case <-ctx.Done():
			case n.mappingChanges <- a:
			}
		})
	}
	for _, tr := range n.core.QUICTransports() {
		n.natWorkers.Add(1)
		go func(t *quic.Transport) {
			defer n.natWorkers.Done()
			buf := make([]byte, 1024)
			for {
				_, _, err := t.ReadNonQUICPacket(ctx, buf)
				if err != nil {
					return
				}
			}
		}(tr)
	}
}
func (n *runtimeNode) natTick(now time.Time, peers map[string]bool) {
	select {
	case a := <-n.mappingChanges:
		n.mapped = a
		n.nextScan = time.Time{}
	default:
	}
	for k := range n.observations {
		if !peers[k] || !n.member(k) {
			n.nextScan = time.Time{}
			delete(n.observations, k)
		}
	}
	refresh := !now.Before(n.nextObserved)
	if refresh {
		n.nextObserved = now.Add(5 * time.Minute)
	}
	if n.view.Load().active {
		for k := range peers {
			if !n.member(k) {
				continue
			}
			expected, waiting := n.expected[k]
			_, seen := n.observations[k]
			if refresh || !n.peers[k] || (!seen && (!waiting || now.After(expected.Expiry))) {
				to, _ := keys.ParseNodeBytes(k)
				v := nonce()
				n.expected[k] = observedRequest{nonceRequest: nonceRequest{v, now.Add(15 * time.Second)}}
				n.sendJSON(to, ext.ObservedReq, map[string]any{"n": v})
			}
		}
	}
	for k, r := range n.expected {
		if now.After(r.Expiry) {
			delete(n.expected, k)
		}
	}
	for k, r := range n.offersSent {
		if now.After(r.Expiry) {
			delete(n.offersSent, k)
		}
	}
	for k := range n.punchRetry {
		if !n.member(k) {
			delete(n.punchRetry, k)
			delete(n.punchDelay, k)
		} else if peers[k] {
			n.punchDelay[k] = 0
		}
	}
}
func (n *runtimeNode) sendJSON(to ed25519.PublicKey, sub byte, v any) {
	b, err := json.Marshal(v)
	if err == nil {
		_ = n.core.SendExt(to, sub, b)
	}
}
func (n *runtimeNode) summarize(local []netip.Addr) {
	obs := memberObservations(n.observations)
	var udp []netip.AddrPort
	for _, tr := range n.core.QUICTransports() {
		if a, ok := tr.Conn.LocalAddr().(*net.UDPAddr); ok {
			udp = append(udp, canonicalSocket(a.AddrPort()))
		}
	}
	var tcp []uint16
	for _, s := range listenerURIs(n.cfg.Listen, manifest.DefaultPort(n.id)) {
		u, _ := url.Parse(s)
		port, _ := strconv.ParseUint(u.Port(), 10, 16)
		if u.Scheme == "tls" {
			tcp = append(tcp, uint16(port))
		}
	}
	now := n.now()
	n.natType, n.observedURIs, n.candidates = natt.Summarize(obs, local, udp, tcp, now)
	n.confirmedMapped = natt.Confirmed(n.mapped, obs, now)
}

// memberObservations flattens the stored views and tags each with the key of
// the member that reported it: natt counts views per member, not per source IP
// (invariant 27).
func memberObservations(byMember map[string][]natt.Observation) []natt.Observation {
	var obs []natt.Observation
	for k, rows := range byMember {
		for _, o := range rows {
			o.Member = k
			obs = append(obs, o)
		}
	}
	return obs
}

func canonicalSocket(ap netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

type observedLink struct {
	kind, id       string
	remote, socket netip.AddrPort
}

func observationLinks(peers []core.PeerInfo, from ed25519.PublicKey) []observedLink {
	var links []observedLink
	for _, p := range peers {
		if !p.Up || !p.Key.Equal(from) {
			continue
		}
		u, err := url.Parse(p.URI)
		if err != nil || (u.Scheme != "quic" && u.Scheme != "tls") {
			continue
		}
		remote, err := netip.ParseAddrPort(p.RemoteAddr)
		if err != nil {
			continue
		}
		socket, err := netip.ParseAddrPort(p.LocalAddr)
		if err != nil {
			continue
		}
		links = append(links, observedLink{u.Scheme, p.LinkID, canonicalSocket(remote), canonicalSocket(socket)})
	}
	return links
}

// acceptObservations attributes each row of a response to the live link it
// names by its observed-link ID (section 6.5); a row without one, with an
// unknown ID or with another transport is dropped.
func acceptObservations(links []observedLink, msg observedMessage, now time.Time) []natt.Observation {
	count := len(msg.Addresses)
	if len(msg.Types) != count || len(msg.Links) != count {
		return nil
	}
	byID := make(map[string]observedLink)
	for _, link := range links {
		if link.id != "" {
			byID[link.id] = link
		}
	}
	var observations []natt.Observation
	for i, s := range msg.Addresses {
		link, ok := byID[msg.Links[i]]
		if !ok || link.kind != msg.Types[i] {
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || !endpoints.Valid("quic://"+ap.String()) {
			continue
		}
		observations = append(observations, natt.Observation{Source: link.remote.Addr(), Socket: link.socket, Address: canonicalSocket(ap), Transport: link.kind, At: now})
	}
	return observations
}

func (n *runtimeNode) observe(from ed25519.PublicKey, sub byte, b []byte) {
	var msg observedMessage
	if json.Unmarshal(b, &msg) != nil {
		return
	}
	k := hex.EncodeToString(from)
	now := n.now()
	links := observationLinks(n.core.GetPeers(), from)
	if len(links) == 0 {
		return
	}
	if sub == ext.ObservedReq {
		response := observedMessage{N: msg.N}
		for _, link := range links {
			response.Addresses = append(response.Addresses, link.remote.String())
			response.Types = append(response.Types, link.kind)
			response.Links = append(response.Links, link.id)
		}
		observedChunks(response, func(chunk observedMessage) { n.sendJSON(from, ext.ObservedResp, chunk) })
		return
	}
	n.storeObserved(k, links, msg, now)
}

func (n *runtimeNode) storeObserved(k string, links []observedLink, msg observedMessage, now time.Time) {
	r, ok := n.expected[k]
	if !ok || r.Nonce != msg.N || now.After(r.Expiry) {
		return
	}
	incoming := acceptObservations(links, msg, now)
	if len(incoming) == 0 {
		return
	}
	var previous []natt.Observation
	if r.received {
		previous = n.observations[k]
	}
	merged := mergeObserved(previous, incoming)
	// An authenticated neighbor can report at most one endpoint per live link.
	if len(merged) > len(links) {
		return
	}
	n.observations[k] = merged
	r.received = true
	n.expected[k] = r
	n.nextScan = time.Time{}
}

type punchMessage struct {
	N          uint64           `json:"n"`
	Candidates []netip.AddrPort `json:"c"`
}

func (n *runtimeNode) canPunch(k string) bool {
	r, ok := n.records[k]
	return n.view.Load().active && n.member(k) && ok && r.Punch && n.cfg.NAT.HolePunching && len(n.core.QUICTransports()) > 0 && (r.NAT != "symmetric" || n.natType != "symmetric")
}
func (n *runtimeNode) punchCandidates() []netip.AddrPort {
	out := slices.Clone(n.candidates)
	for _, s := range n.records[n.self].Endpoints {
		u, _ := url.Parse(s)
		if u.Scheme != "quic" {
			continue
		}
		ap, err := netip.ParseAddrPort(u.Host)
		if err == nil && !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	return out[:min(16, len(out))]
}
func (n *runtimeNode) backoff(k string) {
	d := min(30*time.Minute, max(2*time.Minute, n.punchDelay[k]*2))
	n.punchDelay[k] = d
	n.punchRetry[k] = n.now().Add(d)
}
func (n *runtimeNode) requestPunch(k string) {
	if !n.canPunch(k) || n.punchActive[k] || n.now().Before(n.punchRetry[k]) {
		return
	}
	c := n.punchCandidates()
	if len(c) == 0 {
		return
	}
	to, _ := keys.ParseNodeBytes(k)
	r := nonceRequest{nonce(), n.now().Add(10 * time.Second)}
	n.offersSent[k] = r
	n.backoff(k)
	n.sendJSON(to, ext.PunchOffer, punchMessage{r.Nonce, c})
}
func (n *runtimeNode) punch(from ed25519.PublicKey, sub byte, b []byte) {
	key := hex.EncodeToString(from)
	if !n.canPunch(key) || n.punchActive[key] {
		return
	}
	var msg punchMessage
	if json.Unmarshal(b, &msg) != nil || len(msg.Candidates) > 16 {
		return
	}
	candidates := punchTargets(msg.Candidates, localPrefixes())
	if len(candidates) == 0 {
		return
	}
	if sub == ext.PunchAnswer {
		req, ok := n.offersSent[key]
		if !ok || req.Nonce != msg.N || n.now().After(req.Expiry) {
			return
		}
		delete(n.offersSent, key)
	} else {
		if r, ok := n.offersSent[key]; ok && n.now().Before(r.Expiry) {
			if n.self < key {
				return
			}
			delete(n.offersSent, key)
		} else if n.now().Before(n.punchRetry[key]) {
			return
		}
		local := n.punchCandidates()
		if len(local) == 0 {
			return
		}
		n.sendJSON(from, ext.PunchAnswer, punchMessage{msg.N, local})
		n.backoff(key)
	}
	n.punchActive[key] = true
	n.natWorkers.Add(1)
	go func() { defer n.natWorkers.Done(); n.probePeer(key, msg.N, candidates) }()
}

// punchTargets filters a peer's punch candidates with the endpoint host filter
// and PeerFilter. Private and CGNAT candidates are kept only inside a prefix of
// our own interfaces, so a member cannot aim probes and dials at arbitrary LAN
// hosts.
func punchTargets(offered []netip.AddrPort, local []netip.Prefix) []netip.AddrPort {
	out := []netip.AddrPort{}
	for _, ap := range offered {
		ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		uri := "quic://" + ap.String()
		if !endpoints.Valid(uri) || !peerAllowed(net.IP(ap.Addr().AsSlice())) || slices.Contains(out, ap) {
			continue
		}
		if endpoints.Public(uri) || slices.ContainsFunc(local, func(p netip.Prefix) bool { return p.Contains(ap.Addr()) }) {
			out = append(out, ap)
		}
	}
	return out
}
func (n *runtimeNode) probePeer(key string, v uint64, candidates []netip.AddrPort) {
	defer func() { n.mu.Lock(); delete(n.punchActive, key); n.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(n.natContext, 10*time.Second)
	defer cancel()
	probe := [13]byte{0, 'Y', 'T', 'P', '1'}
	binary.BigEndian.PutUint64(probe[5:], v)
	tr := n.core.QUICTransports()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	client := n.self < key
	started := time.Now()
	type call struct {
		u  *url.URL
		id core.CallID
	}
	var calls []call
	var winner string
	defer func() {
		for _, c := range calls {
			if c.u.Host != winner {
				_ = n.core.RemoveCall(c.u, "", c.id) // only this call: the URI may hold another link by now, even to key (D-25, D-27)
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			view := n.view.Load()
			if _, ok := view.members[key]; !view.active || !ok {
				return
			}
			for _, p := range n.core.GetPeers() {
				if p.Up && hex.EncodeToString(p.Key) == key {
					if u, err := url.Parse(p.URI); err == nil {
						winner = u.Host
					}
					return
				}
			}
			for _, ap := range candidates {
				for _, t := range tr {
					bound, ok := t.Conn.LocalAddr().(*net.UDPAddr)
					if !ok {
						continue
					}
					addr := bound.AddrPort().Addr().Unmap()
					if addr.Is4() != ap.Addr().Is4() && addr != netip.IPv6Unspecified() {
						continue
					}
					_, _ = t.WriteTo(probe[:], net.UDPAddrFromAddrPort(ap))
					break
				}
			}
			if client && time.Since(started) >= 200*time.Millisecond {
				client = false
				for _, ap := range candidates {
					u, _ := url.Parse("quic://" + ap.String() + "?key=" + key)
					if id, err := n.core.Call(u, ""); err == nil {
						calls = append(calls, call{u, id})
					}
				}
			}
		}
	}
}
