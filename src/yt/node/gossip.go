package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

func (n *runtimeNode) sendHave(to ed25519.PublicKey) {
	v := n.view.Load()
	hash := v.hash
	if v.serial == 0 {
		empty := sha256.Sum256(nil)
		hash = hex.EncodeToString(empty[:])
	}
	raw, _ := json.Marshal(offer{v.serial, hash})
	_ = n.core.SendExt(to, ext.ManifestHave, raw)
}

// allowExt is the membership check for ext messages. It takes no locks, so
// core runs it before any per-sender state and receive runs it before GetPeers
// and n.mu. In pending, only manifest gossip is processed, and only from
// members once a manifest is stored, so it does not leak the member list; an
// active node accepts members, and ManifestGet from a just-removed key during
// its grace.
func (n *runtimeNode) allowExt(from ed25519.PublicKey, sub byte) bool {
	v := n.view.Load()
	key := hex.EncodeToString(from)
	if v == nil || key == n.self {
		return false
	}
	if !v.active {
		if !ext.IsManifest(sub) {
			return false
		}
		if v.serial == 0 {
			return true
		}
	}
	_, ok := v.members[key]
	return ok || sub == ext.ManifestGet && n.inGrace(key, time.Now())
}
func (n *runtimeNode) inGrace(key string, now time.Time) bool {
	until, ok := n.grace.Load(key)
	return ok && now.Before(until.(time.Time))
}
func (n *runtimeNode) receive(from ed25519.PublicKey, sub byte, data []byte) {
	if !n.allowExt(from, sub) {
		return
	}
	// Gossip is a neighbor protocol, even while acquiring initial membership.
	if sub != ext.PunchOffer && sub != ext.PunchAnswer && !slices.ContainsFunc(n.core.GetPeers(), func(p core.PeerInfo) bool { return p.Up && p.Key.Equal(from) }) {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	// The view may have changed while waiting for the lock.
	if n.stopped || !n.allowExt(from, sub) {
		return
	}
	key := hex.EncodeToString(from)
	now := time.Now()
	v := n.view.Load()
	switch sub {
	case ext.PunchOffer, ext.PunchAnswer:
		n.punch(from, sub, data)
	case ext.ObservedReq, ext.ObservedResp:
		n.observe(from, sub, data)
	case ext.ManifestHave:
		var o offer
		if json.Unmarshal(data, &o) != nil {
			return
		}
		hash, err := hex.DecodeString(o.Hash)
		if err != nil || len(hash) != sha256.Size {
			return
		}
		o.Hash = hex.EncodeToString(hash)
		previous, known := n.offers[key]
		n.offers[key] = o
		if o.Serial < v.serial {
			n.sendHave(from)
		}
		if v.active && (!known || previous.Serial != o.Serial) {
			n.sendDigest(from)
		}
		n.requestFrom(key, o, now)
	case ext.ManifestGet:
		n.sendManifestChunks(from, data)
	case ext.ManifestData:
		if raw := n.takeManifestChunk(key, now, data); raw != nil {
			n.acceptRelayed(raw, key, now)
		}
	default:
		n.receiveRecord(from, sub, data)
	}
}

// acceptRelayed accepts raw, fetched from the neighbor key. A neighbor whose
// envelope is refused loses its turn; one that sent another envelope of the
// accepted payload was honest and only its request ends.
func (n *runtimeNode) acceptRelayed(raw []byte, key string, now time.Time) {
	err := n.accept(raw, key)
	switch {
	case err == nil:
	case errors.Is(err, trust.ErrAlreadyAccepted):
		delete(n.requests, key)
		n.log.Debugln("Relayed manifest is already accepted:", err)
	default:
		n.requestFailed(key, now)
		logRejected(n.log, "Rejected manifest:", err)
	}
}

// accept stores and applies raw. from is the relaying member key, empty for a local publication.
func (n *runtimeNode) accept(raw []byte, from string) error {
	return n.apply(func() error { return n.store.Accept(raw, from) })
}

// apply runs store, which accepts a manifest into n.store, and applies the result.
func (n *runtimeNode) apply(store func() error) error {
	old := n.view.Load()
	if err := store(); err != nil {
		if m := n.store.Missed(); m != nil && m.Serial != n.missedSerial {
			n.missedSerial = m.Serial
			n.log.Warnf("A newer manifest (serial %d) signed by an unknown key was seen from %s; if a root rotation happened, run yggtail trust reset", m.Serial, m.From)
		}
		return err
	}
	st, m, envelope := n.store.Snapshot()
	if n.beacons != nil {
		if err := n.beacons.Update(st.RootKeys); err != nil {
			return err
		}
	}
	// Publish removal grace before the new membership view so sessions never
	// observe a removal without its authorized fetch window.
	peers := n.core.GetPeers()
	nextMembers := make(map[string]bool, len(m.Nodes))
	for _, member := range m.Nodes {
		nextMembers[member.Key] = true
	}
	now := time.Now()
	for _, p := range peers {
		if !p.Up || len(p.Key) != ed25519.PublicKeySize {
			continue
		}
		key := hex.EncodeToString(p.Key)
		_, wasMember := old.members[key]
		if nextMembers[n.self] && !nextMembers[key] && wasMember {
			n.grace.Store(key, now.Add(10*time.Second))
		}
		if !nextMembers[n.self] || nextMembers[key] {
			n.grace.Delete(key)
		}
	}
	// The gate closes before the view swap; the service worker installs the
	// policy, tun and DNS of the new view and reopens it.
	n.swapView(m, envelope)
	v := n.view.Load()
	for key, r := range n.requests {
		k, _ := keys.ParseNodeBytes(key)
		if r.Serial <= v.serial || !n.allowExt(k, ext.ManifestData) {
			delete(n.requests, key)
		}
	}
	n.prunePushed(v)
	n.refreshRecords(time.Now())
	n.updateManager()
	for _, p := range n.core.GetPeers() {
		if !p.Up || len(p.Key) != ed25519.PublicKeySize {
			continue
		}
		n.sendDigest(p.Key)
		n.sendHave(p.Key)
		if !v.active && old.active {
			n.core.CloseLinksTo(p.Key)
		}
	}
	return nil
}
