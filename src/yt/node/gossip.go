package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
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
func (n *runtimeNode) requestFrom(key string, o offer, now time.Time) {
	if o.Serial <= n.view.Load().serial || n.store.Rejected(o.Hash) {
		return
	}
	if p, ok := n.requests[o.Serial]; ok && now.Before(p.expires) {
		return
	}
	k, _ := keys.ParsePublic(key)
	if err := n.core.SendExt(k, ext.ManifestGet, []byte("{}")); err == nil {
		n.requests[o.Serial] = request{o, key, now.Add(10 * time.Second)}
	}
}
func (n *runtimeNode) retryRequests(now time.Time) {
	for serial, r := range n.requests {
		if now.Before(r.expires) {
			continue
		}
		delete(n.requests, serial)
		for key, o := range n.offers {
			if o.Serial == serial && key != r.key {
				n.requestFrom(key, o, now)
				break
			}
		}
	}
	for key, o := range n.offers {
		n.requestFrom(key, o, now)
	}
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
		if v.serial != 0 {
			_ = n.core.SendExt(from, ext.ManifestData, v.raw)
		}
	case ext.ManifestData:
		sum := sha256.Sum256(data)
		hash := hex.EncodeToString(sum[:])
		for serial, r := range n.requests {
			if r.key == key && now.Before(r.expires) && r.Hash == hash {
				delete(n.requests, serial)
				if err := n.accept(data, key); err != nil {
					n.log.Debugln("Rejected manifest:", err)
				}
				return
			}
		}
	default:
		n.receiveRecord(from, sub, data)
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
	n.setView(m, envelope)
	v := n.view.Load()
	if old.active && !v.active {
		n.stopDNS()
		n.stopTun()
	} else if !old.active && v.active {
		if err := n.startTun(); err != nil {
			select {
			case n.fatal <- err:
			default:
			}
			return err
		}
	}
	n.syncServices(m)
	n.refreshRecords(time.Now())
	n.updateManager()
	for _, p := range n.core.GetPeers() {
		if !p.Up || len(p.Key) != ed25519.PublicKeySize {
			continue
		}
		key := hex.EncodeToString(p.Key)
		if _, ok := v.members[key]; v.active && !ok {
			n.grace.Store(key, time.Now().Add(10*time.Second))
		} else {
			n.grace.Delete(key)
		}
		n.sendDigest(p.Key)
		n.sendHave(p.Key)
		if !v.active && old.active {
			n.core.CloseLinksTo(p.Key)
		}
	}
	return nil
}
