package node

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/natt"
)

// natFixture is an active node with one linked member that may punch: the
// member's record allows it, the node has a QUIC socket and a candidate.
func natFixture(t *testing.T) (*linkedFixture, *linkedPeer, *time.Time) {
	f := newLinkedFixture(t, 1)
	n, peer := f.n, f.peers[0]
	clock := time.Now()
	n.clock = func() time.Time { return clock }
	n.cfg.NAT.HolePunching = true
	if _, err := n.core.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, ""); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); len(n.core.QUICTransports()) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no QUIC transport")
		}
	}
	n.records[peer.key()] = endpoints.Record{Punch: true, NAT: "cone"}
	n.candidates = []netip.AddrPort{netip.MustParseAddrPort("198.51.100.7:23235")}
	return f, peer, &clock
}

func punchBody(nonce uint64, candidates ...string) []byte {
	m := punchMessage{N: nonce, Candidates: []netip.AddrPort{}}
	for _, c := range candidates {
		m.Candidates = append(m.Candidates, netip.MustParseAddrPort(c))
	}
	b, _ := json.Marshal(m)
	return b
}

// punchIdle waits until the probe of a punch has ended.
func punchIdle(t *testing.T, n *runtimeNode, key string) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		n.mu.Lock()
		active := n.punchActive[key]
		n.mu.Unlock()
		if !active {
			return
		}
		if time.Now().After(end) {
			t.Fatal("punch probe did not end")
		}
	}
}

func (f *linkedFixture) punchState(key string) (time.Time, time.Duration, bool) {
	f.n.mu.Lock()
	defer f.n.mu.Unlock()
	return f.n.punchRetry[key], f.n.punchDelay[key], f.n.punchActive[key]
}

// A PunchOffer from a member is answered with the node's candidates and
// starts a probe; offers within the backoff and offers with too many,
// only unusable candidates, or from a member that does not punch are
// ignored (section 6.6).
func TestPunchOffer(t *testing.T) {
	t.Parallel()
	f, peer, clock := natFixture(t)
	n, key := f.n, peer.key()
	n.receive(peer.bytes(), ext.PunchOffer, punchBody(41, "203.0.113.5:40000"))
	var answer punchMessage
	if err := json.Unmarshal(peer.expect(t, ext.PunchAnswer), &answer); err != nil {
		t.Fatal(err)
	}
	if answer.N != 41 || !slices.Equal(answer.Candidates, n.candidates) {
		t.Fatalf("answer %+v", answer)
	}
	if retry, delay, _ := f.punchState(key); delay != 2*time.Minute || !retry.Equal(clock.Add(2*time.Minute)) {
		t.Fatalf("backoff %v until %v", delay, retry)
	}
	// The member is linked already, so the probe ends at its first look.
	punchIdle(t, n, key)

	n.receive(peer.bytes(), ext.PunchOffer, punchBody(42, "203.0.113.5:40000"))
	if _, delay, active := f.punchState(key); delay != 2*time.Minute || active {
		t.Fatal("offer within the backoff answered")
	}
	*clock = clock.Add(2*time.Minute + time.Second)
	many := make([]string, 17)
	for i := range many {
		many[i] = "203.0.113.5:" + strconv.Itoa(40000+i)
	}
	for name, body := range map[string][]byte{
		"17 candidates":  punchBody(43, many...),
		"unusable":       punchBody(43, "127.0.0.1:40000", "[::1]:40000", "[ff02::1]:40000", "0.0.0.0:1"),
		"no candidates":  punchBody(43),
		"malformed JSON": []byte(`{"n":43,"c":"x"}`),
	} {
		n.receive(peer.bytes(), ext.PunchOffer, body)
		if _, delay, active := f.punchState(key); delay != 2*time.Minute || active {
			t.Fatalf("%s: answered", name)
		}
	}
	n.records[key] = endpoints.Record{Punch: false, NAT: "cone"}
	n.receive(peer.bytes(), ext.PunchOffer, punchBody(43, "203.0.113.5:40000"))
	n.records[key] = endpoints.Record{Punch: true, NAT: "symmetric"}
	n.natType = "symmetric"
	n.receive(peer.bytes(), ext.PunchOffer, punchBody(43, "203.0.113.5:40000"))
	n.natType = "unknown"
	n.cfg.NAT.HolePunching = false
	n.receive(peer.bytes(), ext.PunchOffer, punchBody(43, "203.0.113.5:40000"))
	if _, delay, active := f.punchState(key); delay != 2*time.Minute || active {
		t.Fatal("offer answered without punching on both sides")
	}
	n.cfg.NAT.HolePunching = true
	n.records[key] = endpoints.Record{Punch: true, NAT: "cone"}
	// After the backoff the next offer is answered and the backoff doubles;
	// none of the ignored offers was answered before it.
	n.receive(peer.bytes(), ext.PunchOffer, punchBody(44, "203.0.113.5:40000"))
	if err := json.Unmarshal(peer.expect(t, ext.PunchAnswer), &answer); err != nil || answer.N != 44 {
		t.Fatalf("answer %+v %v", answer, err)
	}
	if retry, delay, _ := f.punchState(key); delay != 4*time.Minute || !retry.Equal(clock.Add(4*time.Minute)) {
		t.Fatalf("backoff %v until %v", delay, retry)
	}
	punchIdle(t, n, key)
}

// requestPunch offers the node's candidates once per backoff; only the
// answer with the offered nonce within 10 s starts a probe.
func TestPunchRequestAndAnswer(t *testing.T) {
	t.Parallel()
	f, peer, clock := natFixture(t)
	n, key := f.n, peer.key()
	start := *clock
	n.mu.Lock()
	n.requestPunch(key)
	sent := n.offersSent[key]
	n.mu.Unlock()
	if !sent.Expiry.Equal(start.Add(10 * time.Second)) {
		t.Fatalf("offer expiry %v", sent.Expiry)
	}
	var offered punchMessage
	if err := json.Unmarshal(peer.expect(t, ext.PunchOffer), &offered); err != nil || offered.N != sent.Nonce || !slices.Equal(offered.Candidates, n.candidates) {
		t.Fatalf("offer %+v %v", offered, err)
	}
	n.mu.Lock()
	n.requestPunch(key)
	again := n.offersSent[key]
	n.mu.Unlock()
	if again != sent {
		t.Fatal("second offer within the backoff")
	}
	answer := func(nonce uint64) bool {
		n.receive(peer.bytes(), ext.PunchAnswer, punchBody(nonce, "203.0.113.5:40000"))
		n.mu.Lock()
		defer n.mu.Unlock()
		_, open := n.offersSent[key]
		return !open
	}
	if answer(sent.Nonce + 1) {
		t.Fatal("answer with another nonce taken")
	}
	*clock = start.Add(11 * time.Second)
	if answer(sent.Nonce) {
		t.Fatal("late answer taken")
	}
	*clock = start.Add(9 * time.Second)
	if !answer(sent.Nonce) {
		t.Fatal("answer not taken")
	}
	punchIdle(t, n, key)
	answer(sent.Nonce)
	if _, _, active := f.punchState(key); active {
		t.Fatal("answer taken twice")
	}
}

// Two offers that cross: the node with the lower key keeps its own offer
// and ignores the other; the higher one answers.
func TestPunchOffersCross(t *testing.T) {
	t.Parallel()
	f, peer, clock := natFixture(t)
	n, key := f.n, peer.key()
	n.mu.Lock()
	n.offersSent[key] = nonceRequest{7, clock.Add(10 * time.Second)}
	n.punchRetry[key] = clock.Add(time.Hour) // a crossing offer skips the backoff
	n.mu.Unlock()
	n.receive(peer.bytes(), ext.PunchOffer, punchBody(8, "203.0.113.5:40000"))
	n.mu.Lock()
	_, kept := n.offersSent[key]
	n.mu.Unlock()
	if kept != (n.self < key) {
		t.Fatalf("self < peer %v, own offer kept %v", n.self < key, kept)
	}
	if !kept {
		var answer punchMessage
		if err := json.Unmarshal(peer.expect(t, ext.PunchAnswer), &answer); err != nil || answer.N != 8 {
			t.Fatalf("answer %+v %v", answer, err)
		}
	}
	punchIdle(t, n, key)
}

// ObservedReq is answered with the live links to the asking member, each
// with its address, transport and observed-link ID (section 6.5); an
// ObservedResp counts only with the requested nonce before its expiry.
func TestObservedInput(t *testing.T) {
	t.Parallel()
	f, peer, clock := natFixture(t)
	n, key := f.n, peer.key()
	var link observedLink
	for _, l := range observationLinks(n.core.GetPeers(), peer.bytes()) {
		link = l
	}
	if link.id == "" {
		t.Fatal("no observed link")
	}
	n.receive(peer.bytes(), ext.ObservedReq, []byte(`{"n":77}`))
	var resp observedMessage
	if err := json.Unmarshal(peer.expect(t, ext.ObservedResp), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.N != 77 || !slices.Equal(resp.Addresses, []string{link.remote.String()}) || !slices.Equal(resp.Types, []string{"tls"}) || !slices.Equal(resp.Links, []string{link.id}) {
		t.Fatalf("response %+v, link %+v", resp, link)
	}

	reported := "198.51.100.30:23235"
	body := func(nonce uint64) []byte {
		b, _ := json.Marshal(observedMessage{N: nonce, Addresses: []string{reported}, Types: []string{"tls"}, Links: []string{link.id}})
		return b
	}
	stored := func() []natt.Observation {
		n.mu.Lock()
		defer n.mu.Unlock()
		return slices.Clone(n.observations[key])
	}
	start := *clock
	n.mu.Lock()
	n.expected[key] = observedRequest{nonceRequest: nonceRequest{88, start.Add(15 * time.Second)}}
	n.mu.Unlock()
	n.receive(peer.bytes(), ext.ObservedResp, body(89))
	n.receive(peer.bytes(), ext.ObservedResp, []byte(`{"n":88,"a":"x"}`))
	*clock = start.Add(16 * time.Second)
	n.receive(peer.bytes(), ext.ObservedResp, body(88))
	if len(stored()) != 0 {
		t.Fatal("wrong nonce, malformed or late response stored")
	}
	*clock = start.Add(time.Second)
	n.receive(peer.bytes(), ext.ObservedResp, body(88))
	obs := stored()
	if len(obs) != 1 || obs[0].Address.String() != reported || obs[0].Source != link.remote.Addr() || !obs[0].At.Equal(*clock) {
		t.Fatalf("observations %+v", obs)
	}
}

// natTick asks every linked member for its view, expires requests and
// offers by the given time, and forgets the NAT state of non-members.
func TestNatTick(t *testing.T) {
	t.Parallel()
	f, peer, clock := natFixture(t)
	n, key := f.n, peer.key()
	peers := map[string]bool{key: true}
	start := *clock
	n.mu.Lock()
	n.natTick(start, peers)
	first := n.expected[key]
	n.peers = peers
	n.mu.Unlock()
	if !first.Expiry.Equal(start.Add(15 * time.Second)) {
		t.Fatalf("request expiry %v", first.Expiry)
	}
	var req observedMessage
	if err := json.Unmarshal(peer.expect(t, ext.ObservedReq), &req); err != nil || req.N != first.Nonce {
		t.Fatalf("request %+v %v", req, err)
	}

	n.mu.Lock()
	n.observations["stranger"] = []natt.Observation{{}}
	n.punchRetry["stranger"], n.punchDelay["stranger"] = start, time.Minute
	n.punchRetry[key], n.punchDelay[key] = start.Add(time.Hour), 8*time.Minute
	n.offersSent[key] = nonceRequest{1, start.Add(time.Second)}
	// Within the expiry nothing is asked again and nothing expires.
	n.natTick(start.Add(time.Second), peers)
	if n.expected[key] != first || len(n.offersSent) != 1 {
		t.Fatal("request or offer replaced before it expired")
	}
	n.natTick(start.Add(16*time.Second), peers)
	second := n.expected[key]
	_, stranger := n.observations["stranger"]
	_, strangerRetry := n.punchRetry["stranger"]
	_, offer := n.offersSent[key]
	delay := n.punchDelay[key]
	n.mu.Unlock()
	if second.Nonce == first.Nonce || !second.Expiry.Equal(start.Add(31*time.Second)) {
		t.Fatalf("expired request not renewed: %+v", second)
	}
	if err := json.Unmarshal(peer.expect(t, ext.ObservedReq), &req); err != nil || req.N != second.Nonce {
		t.Fatalf("request %+v %v", req, err)
	}
	if stranger || strangerRetry || offer {
		t.Fatal("state of a non-member or an expired offer kept")
	}
	if delay != 0 {
		t.Fatal("punch backoff not reset for a linked member")
	}
}
