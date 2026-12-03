package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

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
func (n *runtimeNode) receive(from ed25519.PublicKey, sub byte, data []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.stopped {
		return
	}
	key := hex.EncodeToString(from)
	now := time.Now()
	v := n.view.Load()
	if sub == ext.PunchOffer || sub == ext.PunchAnswer {
		if v.active && n.member(key) {
			n.punch(from, sub, data)
		}
		return
	}
	// Gossip is a neighbor protocol, even while acquiring initial membership.
	linked := false
	for _, p := range n.core.GetPeers() {
		if p.Up && p.Key.Equal(from) {
			linked = true
			break
		}
	}
	if !linked {
		return
	}
	graceRequest := sub == ext.ManifestGet && now.Before(n.grace[key])
	if _, ok := v.members[key]; v.active && !ok && !graceRequest {
		return
	}
	if !ext.IsManifest(sub) {
		if v.active && n.member(key) {
			if sub == ext.ObservedReq || sub == ext.ObservedResp {
				n.observe(from, sub, data)
			} else {
				n.receiveRecord(from, sub, data)
			}
		}
		return
	}
	switch sub {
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
				if err := n.accept(data); err != nil {
					n.log.Debugln("Rejected manifest:", err)
				}
				return
			}
		}
	}
}

func (n *runtimeNode) accept(raw []byte) error {
	old := n.view.Load()
	if err := n.store.Accept(raw); err != nil {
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
			n.grace[key] = time.Now().Add(10 * time.Second)
		} else {
			delete(n.grace, key)
		}
		n.sendDigest(p.Key)
		n.sendHave(p.Key)
		if !v.active && old.active {
			n.core.CloseLinksTo(p.Key)
		}
	}
	return nil
}
