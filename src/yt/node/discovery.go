package node

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/endpoints"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/linkmgr"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

// discovery is the endpoint record state. sendRecordMessage and key are set
// once during startup; n.mu guards the rest, the flush timer's function
// included.
type discovery struct {
	sendRecordMessage func(ed25519.PublicKey, byte, []byte) error
	key               *keys.MLDSA65Identity
	records           map[string]endpoints.Record
	forward           map[string]string
	flush             *time.Timer
	nextScan          time.Time
	shown             []endpoints.Endpoint
	prefixes          []netip.Prefix // localPrefixes, read at prefixesAt
	prefixesAt        time.Time
}

// scanInterval is how often the own endpoint set and the local prefixes
// given to linkmgr are read from the interfaces.
const scanInterval = 30 * time.Second

// Hooks for tests that count the costly steps of endpoint gossip.
var (
	verifyRecord  = endpoints.VerifyIf
	localIPs      = endpoints.LocalIPs
	scanPrefixes  = localPrefixes
	managerUpdate = (*linkmgr.Manager).Update
)

func (n *runtimeNode) initRecords(key *keys.MLDSA65Identity) {
	n.key = key
	n.records = map[string]endpoints.Record{}
	n.forward = map[string]string{}
	if n.cache.Records == nil {
		n.cache.Records = make(map[string]json.RawMessage)
	}
	for k, raw := range n.cache.Records {
		// The strict envelope form is for the network; a cache file that a
		// tool re-indented still holds the signer's bytes once compacted.
		var compact bytes.Buffer
		if json.Compact(&compact, raw) == nil {
			raw = compact.Bytes()
			n.cache.Records[k] = raw
		}
		r, err := endpoints.Verify(raw, n.id, n.member)
		if err != nil || r.Key != k {
			delete(n.cache.Records, k)
			n.dirty = true
			continue
		}
		n.records[k] = r
	}
}
func (n *runtimeNode) member(key string) bool { _, ok := n.view.Load().members[key]; return ok }
func (n *runtimeNode) refreshRecords(now time.Time) {
	for k := range n.records {
		if !n.member(k) {
			delete(n.records, k)
			delete(n.cache.Records, k)
			delete(n.forward, k)
			n.dirty = true
		}
	}
	if !n.view.Load().active || now.Before(n.nextScan) {
		return
	}
	// Set first: a failing read is retried and logged once per interval.
	n.nextScan = now.Add(scanInterval)
	local, err := localIPs(n.tunName())
	if err != nil {
		n.log.Warnln("Reading interface addresses:", err)
		return
	}
	n.updateManager()
	n.summarize(local)
	punch := n.cfg.NAT.HolePunching && len(n.core.QUICTransports()) > 0
	list := endpoints.Collect(n.cfg.Advertise, listenerURIs(n.cfg.Listen, manifest.DefaultPort(n.id)), n.confirmedMapped, n.observedURIs, local, manifest.DefaultPort(n.id))
	uris := endpoints.URIs(list)
	prev, ok := n.records[n.self]
	if !ok || !slices.Equal(uris, prev.Endpoints) || prev.NAT != n.natType || prev.Punch != punch {
		if next := n.lastIssued.Add(10 * time.Second); now.Before(next) {
			n.nextScan = next
			return
		}
		r, raw, err := endpoints.Issue(n.dir, n.id, n.key, uris, n.natType, punch)
		if err != nil {
			n.log.Errorln("Issuing endpoint record:", err)
			return
		}
		n.lastIssued = now
		n.saveRecord(r, raw, "")
		prev = r
	}
	n.showEndpoints(list, prev.Seq)
}

// showEndpoints logs a changed own endpoint set as bootstrap URIs pinned to the own key (section 6.5.1).
func (n *runtimeNode) showEndpoints(list []endpoints.Endpoint, seq uint64) {
	pinned := make([]endpoints.Endpoint, len(list))
	for i, e := range list {
		e.URI += "?key=" + n.self
		pinned[i] = e
	}
	if n.shown != nil && slices.Equal(pinned, n.shown) {
		return
	}
	n.shown = pinned
	if len(pinned) == 0 {
		n.log.Warnln("no endpoints yet; other nodes cannot dial this node")
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "endpoints changed (seq %d), bootstrap URIs:", seq)
	for _, e := range pinned {
		fmt.Fprintf(&b, "\n  %s  source=%s  scope=%s", e.URI, e.Source, e.Scope)
		if e.Source == "observed" {
			fmt.Fprintf(&b, "  nat=%s", n.natType)
		}
	}
	n.log.Infoln(b.String())
}

// saveRecord stores a newer record and schedules its forwarding. The caller
// updates linkmgr once for a batch of records (updateManager); the own record
// is not given to linkmgr.
func (n *runtimeNode) saveRecord(r endpoints.Record, raw []byte, from string) {
	n.records[r.Key] = r
	n.cache.Records[r.Key] = slices.Clone(raw)
	n.dirty = true
	n.forward[r.Key] = from
	if n.flush == nil {
		n.flush = time.AfterFunc(200*time.Millisecond, func() {
			n.mu.Lock()
			defer n.mu.Unlock()
			n.flush = nil
			if n.stopped {
				return
			}
			for _, p := range n.core.GetPeers() {
				if !p.Up {
					continue
				}
				key := hex.EncodeToString(p.Key)
				if !n.member(key) {
					continue
				}
				var batch []json.RawMessage
				for k, src := range n.forward {
					if key != src && n.cache.Records[k] != nil {
						batch = append(batch, n.cache.Records[k])
					}
				}
				n.sendRecords(p.Key, batch)
			}
			clear(n.forward)
		})
	}
}
func (n *runtimeNode) sendRecords(to ed25519.PublicKey, entries []json.RawMessage) {
	for len(entries) > 0 {
		size := 8
		end := 0
		for end < len(entries) && size+len(entries[end])+1 <= ext.MaxBodySize {
			size += len(entries[end]) + 1
			end++
		}
		if end == 0 {
			return
		}
		// Joined as they are: json.Marshal would escape <, > and & inside a
		// member's record and push the batch over the limit.
		raw := []byte(`{"r":[`)
		for i, entry := range entries[:end] {
			if i > 0 {
				raw = append(raw, ',')
			}
			raw = append(raw, entry...)
		}
		raw = append(raw, "]}"...)
		_ = n.sendRecordMessage(to, ext.EndpointRecords, raw)
		entries = entries[end:]
	}
}
func (n *runtimeNode) sendDigest(to ed25519.PublicKey) {
	if !n.view.Load().active {
		return
	}
	var list [][2]any
	for k, r := range n.records {
		list = append(list, [2]any{k, r.Seq})
	}
	// The manifest caps membership at 250 nodes, a full digest fits 60 KiB.
	raw, _ := json.Marshal(struct {
		R [][2]any `json:"r"`
	}{list})
	_ = n.sendRecordMessage(to, ext.EndpointDigest, raw)
}
func (n *runtimeNode) receiveRecord(from ed25519.PublicKey, sub byte, body []byte) {
	switch sub {
	case ext.EndpointDigest:
		var msg struct{ R [][]json.RawMessage }
		if json.Unmarshal(body, &msg) != nil || len(msg.R) > 250 {
			return
		}
		want := []string{}
		var theirSelfSeq uint64
		for _, row := range msg.R {
			var key string
			var seq uint64
			if len(row) != 2 || json.Unmarshal(row[0], &key) != nil || json.Unmarshal(row[1], &seq) != nil || !n.member(key) {
				continue
			}
			if key == n.self {
				theirSelfSeq = seq
				continue
			}
			if seq > n.records[key].Seq && !slices.Contains(want, key) {
				want = append(want, key)
			}
		}
		// A neighbor that just activated may have missed our initial record.
		if ours := n.records[n.self]; ours.Seq > theirSelfSeq {
			n.sendRecords(from, []json.RawMessage{n.cache.Records[n.self]})
		}
		for start := 0; start < len(want); start += 64 {
			b, _ := json.Marshal(map[string][]string{"keys": want[start:min(start+64, len(want))]})
			_ = n.sendRecordMessage(from, ext.EndpointGet, b)
		}
	case ext.EndpointGet:
		var msg struct{ Keys []string }
		if json.Unmarshal(body, &msg) != nil || len(msg.Keys) > 64 {
			return
		}
		var batch []json.RawMessage
		for _, k := range msg.Keys {
			if r := n.cache.Records[k]; r != nil {
				batch = append(batch, r)
			}
		}
		n.sendRecords(from, batch)
	case ext.EndpointRecords:
		var msg struct{ R []json.RawMessage }
		if json.Unmarshal(body, &msg) != nil || len(msg.R) > 250 {
			return
		}
		// Only a newer record of a member other than ourselves is verified,
		// and only its first copy in a message: replays and duplicates are
		// refused before the signature is checked, so they cannot hold n.mu.
		seen := make(map[string]bool, len(msg.R))
		fresh := func(key string, seq uint64) bool {
			if seen[key] || key == n.self || !n.member(key) || seq <= n.records[key].Seq {
				return false
			}
			seen[key] = true
			return true
		}
		saved := false
		for _, raw := range msg.R {
			r, err := verifyRecord(raw, n.id, fresh)
			if err != nil {
				continue
			}
			n.saveRecord(r, raw, hex.EncodeToString(from))
			saved = true
		}
		if saved {
			n.updateManager()
		}
	}
}
func (n *runtimeNode) hasPublic(k string) bool {
	return slices.ContainsFunc(n.records[k].Endpoints, endpoints.Public)
}
func (n *runtimeNode) recordPayloads() []endpoints.Record {
	keys := make([]string, 0, len(n.records))
	for k := range n.records {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]endpoints.Record, 0, len(keys))
	for _, k := range keys {
		out = append(out, n.records[k])
	}
	return out
}

// updateManager hands linkmgr the members' records, the hints and the local
// prefixes. A pending node gets the cached records of its stored manifest's
// members too, so it can reach them when its hints are stale (section 15
// item 136); its inbound links stay refused (invariant 19). A view without a
// manifest has no members, so no records.
func (n *runtimeNode) updateManager() {
	if n.manager == nil {
		return
	}
	records := map[string][]string{}
	for k, r := range n.records {
		if k != n.self && n.member(k) {
			records[k] = r.Endpoints
		}
	}
	managerUpdate(n.manager, records, n.cache.Bootstrap, n.localPrefixes(time.Now()))
}

// localPrefixes caches the package function for scanInterval: it dumps the
// interface addresses over netlink, and record batches update linkmgr often.
func (n *runtimeNode) localPrefixes(now time.Time) []netip.Prefix {
	if n.prefixesAt.IsZero() || now.Sub(n.prefixesAt) >= scanInterval || now.Before(n.prefixesAt) {
		n.prefixes, n.prefixesAt = scanPrefixes(), now
	}
	return n.prefixes
}

// localPrefixes returns the dialable prefixes of this machine's interfaces.
func localPrefixes() []netip.Prefix {
	var local []netip.Prefix
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && peerAllowed(net.IP(p.Addr().AsSlice())) {
			local = append(local, p.Masked())
		}
	}
	return local
}
