package node

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/beacon"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/linkmgr"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
)

// maxInboundPerKey bounds the inbound links one member can hold open to a node.
const maxInboundPerKey = 4

type membership struct {
	active    bool
	members   map[string]manifest.Node
	ids       map[types.NodeID]struct{} // the members again, for the per-packet checks
	selfID    types.NodeID
	addresses map[address.Address]ed25519.PublicKey
	subnets   map[address.Subnet]ed25519.PublicKey
	serial    uint64
	hash      string
	raw       []byte
	manifest  *manifest.Manifest // nil without a manifest
}

// PeerCacheVersion identifies cached endpoint records and pins by digest node IDs.
const PeerCacheVersion = 2

type peerCache struct {
	Version   int                          `json:"v"`
	Bootstrap []string                     `json:"bootstrap"`
	Records   map[string]json.RawMessage   `json:"records"`
	Dial      map[string]linkmgr.DialState `json:"dial"`
}
type offer struct {
	Serial uint64 `json:"serial"`
	Hash   string `json:"hash"`
}

// runtimeNode is one running instance. Its fields fall into four groups by
// how goroutines share them; a field is read or written only as its group
// allows.
type runtimeNode struct {
	// Set once by Run before any goroutine that reads them starts, then
	// read-only. core and rwc exist before the listeners open; manager
	// before its goroutine and the handlers; beacons before the handlers
	// (linkmgr's goroutine never reads it). key and sendRecordMessage of
	// discovery and the fields natState marks belong here too.
	id, dir, self string
	raw           [3]byte
	cfg           config.Config
	log           core.Logger
	store         *trust.Store // has its own lock
	core          *core.Core
	rwc           *ipv6rwc.ReadWriteCloser
	manager       *linkmgr.Manager
	beacons       *beacon.Service
	fatal         chan error       // buffered 1: the first fatal error (fail)
	clock         func() time.Time // nil: time.Now; tests of nat.go and services.go set it

	// Safe for any goroutine without n.mu: the filters core calls (allowKey,
	// allowExt, allowSession), the tun and overlay copies and the push server
	// read these.
	view   atomic.Pointer[membership]
	device atomic.Pointer[tunDevice]
	grace  sync.Map // hex key -> time.Time: end of a removed key's grace
	pushed sync.Map // hex key -> serial last pushed to it
	pushes pushLimiter

	// mu guards the fields below and those of discovery and natState that
	// they do not mark otherwise: the ext handler, push acceptance, the
	// tick, the record flush, the punch requests and the admin handlers
	// take it. Nothing under it waits for nft, tun or resolvectl.
	mu                 sync.Mutex
	stopped            bool // shutdown began: handlers that take mu return at once
	warmup             map[string]time.Time
	cache              peerCache
	dirty              bool // cache differs from peers.cache
	peers              map[string]bool
	offers             map[string]offer
	requests           map[string]*request
	failed             map[string]time.Time // neighbor -> its last failed manifest request
	nextHave, nextSave time.Time
	nextOverlay        time.Time
	missedSerial       uint64
	discovery
	natState

	// The firewall, tun and DNS state of the service worker, under its own
	// svcMu and never n.mu (field list in services.go).
	services
}

// now is the clock of nat.go and services.go.
func (n *runtimeNode) now() time.Time {
	if n.clock != nil {
		return n.clock()
	}
	return time.Now()
}

func (n *runtimeNode) setView(m *manifest.Manifest, raw []byte) {
	v := &membership{members: map[string]manifest.Node{}, ids: map[types.NodeID]struct{}{}, addresses: map[address.Address]ed25519.PublicKey{}, subnets: map[address.Subnet]ed25519.PublicKey{}, raw: raw, manifest: m}
	v.selfID, _ = keys.ParseNodeID(n.self)
	if m != nil {
		if _, warnings, _ := manifest.Decode(raw); n.log != nil {
			for _, warning := range warnings {
				n.log.Warnln(warning)
			}
		}
		sum := sha256.Sum256(raw)
		v.hash = hex.EncodeToString(sum[:])
		v.serial = m.Network.Serial
		for _, node := range m.Nodes {
			id, _ := keys.ParseNodeID(node.Key)
			k := ed25519.PublicKey(id[:])
			v.members[node.Key] = node
			v.ids[id] = struct{}{}
			v.addresses[*address.NodeAddrForID(n.raw, id)] = k
			v.subnets[*address.NodeSubnetForID(n.raw, id)] = k
		}
		_, v.active = v.members[n.self]
	}
	n.view.Store(v)
}

// admitsSource reports whether tun traffic from the node with this key is
// accepted: only between active members. It runs for every received packet.
func (v *membership) admitsSource(k ed25519.PublicKey) bool {
	if !v.active || len(k) != len(types.NodeID{}) {
		return false
	}
	_, ok := v.ids[types.NodeID(k)]
	return ok
}

// beaconPeer accepts a beacon sender listed in the manifest, or any sender without a manifest.
func (n *runtimeNode) beaconPeer(k ed25519.PublicKey) bool {
	v := n.view.Load()
	_, ok := v.members[hex.EncodeToString(k)]
	return ok || v.hash == ""
}

// allowKey is the membership filter of links. It must stay free of side
// effects (no logging, counters, dials or state changes): with
// AuthenticatedHandshake core calls it on keys a peer merely claims, before
// any proof, so anyone can call it with any key.
func (n *runtimeNode) allowKey(k ed25519.PublicKey, inbound bool) bool {
	v := n.view.Load()
	key := hex.EncodeToString(k)
	if key == n.self {
		return false
	}
	// Pending: outbound only, and only to members once a manifest is stored, so
	// an excluded or not yet listed node does not link with strangers (section 13, item 12).
	if !v.active {
		if inbound {
			return false
		}
		if v.serial == 0 {
			return true
		}
	}
	_, ok := v.members[key]
	return ok
}

// loadCache reads peers.cache and adds the --bootstrap hints. The file is a
// rebuildable cache: an unreadable, malformed or foreign-version file and a
// cached hint that no longer validates are logged and dropped (entries of
// another version are never reused), and the file is rewritten at the next
// save. Only an invalid hint argument is an error.
func (n *runtimeNode) loadCache(hints []string) error {
	empty := func() peerCache {
		return peerCache{Version: PeerCacheVersion, Records: map[string]json.RawMessage{}, Dial: map[string]linkmgr.DialState{}}
	}
	n.cache = empty()
	path := filepath.Join(n.dir, "peers.cache")
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		n.log.Warnln("Ignoring the peer cache:", err)
		n.dirty = true
	default:
		if err = json.Unmarshal(data, &n.cache); err == nil && n.cache.Version != PeerCacheVersion {
			err = fmt.Errorf("version %d, expected %d", n.cache.Version, PeerCacheVersion)
		}
		if err != nil {
			n.log.Warnf("Ignoring the peer cache %s: %s", path, err)
			n.cache = empty()
			n.dirty = true
		}
	}
	cached := n.cache.Bootstrap
	n.cache.Bootstrap = nil
	for _, h := range cached {
		if err := n.hint(h, false); err != nil {
			n.log.Warnf("Dropping cached bootstrap hint %q: %s", h, err)
			n.dirty = true
		}
	}
	for _, h := range hints {
		if err := n.hint(h, false); err != nil {
			return err
		}
	}
	return nil
}
func (n *runtimeNode) hint(h string, forget bool) error {
	if _, err := hintURI(h); err != nil {
		return err
	}
	n.cache.Bootstrap = slices.DeleteFunc(n.cache.Bootstrap, func(s string) bool { return s == h })
	if !forget {
		n.cache.Bootstrap = append(n.cache.Bootstrap, h)
		if len(n.cache.Bootstrap) > 8 {
			n.cache.Bootstrap = n.cache.Bootstrap[1:]
		}
	}
	n.dirty = true
	n.updateManager()
	return nil
}
func (n *runtimeNode) saveCache() error {
	if n.manager != nil {
		dial := n.manager.DialCache()
		if !maps.Equal(dial, n.cache.Dial) {
			n.cache.Dial = dial
			n.dirty = true
		}
	}
	if !n.dirty {
		return nil
	}
	raw, err := json.Marshal(n.cache)
	if err == nil {
		err = statefile.Write(filepath.Join(n.dir, "peers.cache"), raw, 0600)
	}
	if err == nil {
		n.dirty = false
	}
	return err
}
func (n *runtimeNode) tick(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	peers := map[string]bool{}
	if !now.Before(n.nextOverlay) {
		overlay.Set(overlay.Scan(filepath.Dir(n.dir), n.id))
		n.nextOverlay = now.Add(time.Minute)
	}
	refresh := !now.Before(n.nextHave)
	if refresh {
		n.nextHave = now.Add(time.Duration(50+rand.IntN(21)) * time.Second)
	}
	for _, p := range n.core.GetPeers() {
		if !p.Up || len(p.Key) != ed25519.PublicKeySize {
			continue
		}
		key := hex.EncodeToString(p.Key)
		if !n.allowKey(p.Key, p.Inbound) && !n.inGrace(key, now) {
			n.core.CloseLinksTo(p.Key)
			continue
		}
		peers[key] = true
		if !n.peers[key] {
			n.warmup[key] = now.Add(4 * time.Second)
		}
		due, warming := n.warmup[key]
		if refresh || !n.peers[key] || (warming && !now.Before(due)) {
			n.sendDigest(p.Key)
			n.sendHave(p.Key)
			if warming && !now.Before(due) {
				if _, confirmed := n.offers[key]; confirmed {
					delete(n.warmup, key)
				} else {
					n.warmup[key] = now.Add(5 * time.Second)
				}
			}
		}
	}
	for k := range n.offers {
		if !peers[k] {
			delete(n.offers, k)
		}
	}
	for k, at := range n.failed {
		if now.Sub(at) > failedRetention {
			delete(n.failed, k)
		}
	}
	for key := range n.warmup {
		if !peers[key] {
			delete(n.warmup, key)
		}
	}
	n.natTick(now, peers)
	n.peers = peers
	n.grace.Range(func(key, until any) bool {
		if !now.Before(until.(time.Time)) {
			k, _ := keys.ParseNodeBytes(key.(string))
			n.core.CloseLinksTo(k)
			n.grace.Delete(key)
		}
		return true
	})
	n.refreshRecords(now)
	n.retryRequests(now)
	if !now.Before(n.nextSave) {
		if err := n.saveCache(); err != nil {
			n.log.Errorln("Saving peer cache:", err)
		}
		n.nextSave = now.Add(30 * time.Second)
	}
}

// fail hands a terminal runtime failure to Run without blocking a handler.
func (n *runtimeNode) fail(err error) {
	select {
	case n.fatal <- err:
	default:
	}
}
