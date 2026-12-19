package node

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/linkmgr"
	"maps"
	"math/rand/v2"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	upstream "github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
	"github.com/yggdrasil-network/yggdrasil-go/src/ipv6rwc"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/acl"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/beacon"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
	"golang.org/x/sys/unix"
)

// maxInboundPerKey bounds the inbound links one member can hold open to a node.
const maxInboundPerKey = 4

type membership struct {
	active    bool
	members   map[string]manifest.Node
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
type runtimeNode struct {
	natState
	beacons *beacon.Service
	discovery
	services
	warmup             map[string]time.Time
	stopped            bool
	id, dir, self      string
	raw                [3]byte
	cfg                config.Config
	log                core.Logger
	core               *core.Core
	rwc                *ipv6rwc.ReadWriteCloser
	store              *trust.Store
	view               atomic.Pointer[membership]
	device             atomic.Pointer[tunDevice]
	mu                 sync.Mutex
	cache              peerCache
	dirty              bool
	peers              map[string]bool
	offers             map[string]offer
	requests           map[string]*request
	failed             map[string]time.Time // neighbor -> its last failed manifest request
	grace              sync.Map             // hex key -> time.Time; read without n.mu by allowExt
	nextHave, nextSave time.Time
	nextOverlay        time.Time
	manager            *linkmgr.Manager
	missedSerial       uint64
	fatal              chan error
	pushes             pushLimiter
	pushed             sync.Map // hex key -> serial last pushed to it
}

// Run runs the node of network id until ctx ends; ready, if not nil, is
// called once the node serves its admin socket.
func Run(ctx context.Context, id string, cfg config.Config, stateDir string, bootstrap []string, logger core.Logger, ready func()) error {
	rawID, ok := manifest.RawID(id)
	if !ok {
		return errors.New("invalid network id")
	}
	lock, err := os.OpenFile(filepath.Join(stateDir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("node is not joined, use yggtail join")
	}
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fmt.Errorf("lock instance: %w", err)
	}
	keyPath := filepath.Join(stateDir, "node.key")
	if info, err := os.Stat(keyPath); err == nil && info.Mode().Perm()&0077 != 0 {
		logger.Warnln("Private key permissions should be 0600:", keyPath)
	}
	key, err := keys.LoadMLDSA65(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("node is not joined, use yggtail join")
	}
	if err != nil {
		return err
	}
	store, err := trust.Open(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("node is not joined, use yggtail join")
	}
	if err != nil {
		return err
	}
	if err := store.Ignored(); err != nil {
		logger.Warnln("Ignoring stored manifest, starting in pending:", err)
	}
	st, m, envelope := store.Snapshot()
	if st.ID != id {
		return errors.New("trust id differs from instance id")
	}
	cert, err := upstream.NewIdentityCertificate(key.PrivateKey(), key.ID())
	if err != nil {
		return err
	}
	address.SetNetwork(rawID)
	n := &runtimeNode{id: id, dir: stateDir, cfg: cfg, self: key.IDHex(), store: store, log: logger, peers: map[string]bool{}, offers: map[string]offer{}, requests: map[string]*request{}, fatal: make(chan error, 1)}
	n.raw = rawID
	// Every network of this machine is an overlay range, never an underlay address.
	overlay.Set(overlay.Scan(filepath.Dir(stateDir), id))
	n.nextOverlay = time.Now().Add(time.Minute)
	n.warmup = make(map[string]time.Time)
	n.setView(m, envelope)
	if err = n.loadCache(bootstrap); err != nil {
		return err
	}
	if err := n.checkRoute(); err != nil {
		return err
	}
	if err := n.prepareFirewall(); err != nil {
		return err
	}
	n.initRecords(key)
	// A standby relay must also detect a silent neighbor when no mesh payload is
	// crossing their QUIC link. Allow one keepalive interval plus the three
	// seconds Ironwood allows an active peer to respond. QUIC extends the idle
	// deadline to at least three probe timeouts on high-latency paths.
	n.core, err = core.New(cert, logger, core.Identity{NodeIdentity: key}, core.SharedQUIC(true),
		core.QUICLiveness{IdleTimeout: 4 * time.Second, KeepAlive: time.Second},
		core.KeyFilter(n.allowKey), core.ExtFilter(n.allowExt), core.SessionPolicy(n.allowSession),
		core.RoutingMembership{Member: func(id types.NodeID) bool { return n.member(hex.EncodeToString(id[:])) }, NonmemberLimit: 256}, core.PeerFilter(peerAllowed), core.NodeInfoPrivacy(true),
		core.AuthenticatedHandshake(true), core.MaxInboundPerKey(maxInboundPerKey), core.ManifestPush(true))
	if err != nil {
		if n.firewall != nil {
			_ = n.firewall.Remove()
		}
		return err
	}
	defer func() {
		n.mu.Lock()
		n.stopped = true
		if n.flush != nil {
			n.flush.Stop()
		}
		n.mu.Unlock()
		n.core.SetExtHandler(nil)
		n.core.SetManifestPushHandler(nil)
		if n.beacons != nil {
			_ = n.beacons.Close()
		}
		// The service worker has stopped (a later defer): DNS, tun, then the table.
		n.stopServices()
		n.core.Stop()
		n.mu.Lock()
		defer n.mu.Unlock()
		if err := n.saveCache(); err != nil {
			logger.Errorln("Saving peer cache:", err)
		}
	}()
	n.sendRecordMessage = n.core.SendExt
	n.rwc = ipv6rwc.NewReadWriteCloser(n.core)
	traffic := &linkmgr.Traffic{}
	n.rwc.SetKeyResolver(func(a address.Address) (ed25519.PublicKey, bool) {
		k, ok := n.view.Load().addresses[a]
		if ok {
			traffic.Mark(k)
		}
		return k, ok
	})
	n.rwc.SetSubnetResolver(func(s address.Subnet) (ed25519.PublicKey, bool) {
		k, ok := n.view.Load().subnets[s]
		if ok {
			traffic.Mark(k)
		}
		return k, ok
	})
	n.rwc.SetSourceFilter(func(k ed25519.PublicKey) bool {
		v := n.view.Load()
		_, ok := v.members[hex.EncodeToString(k)]
		if v.active && ok {
			traffic.Mark(k)
			return true
		}
		return false
	})

	for _, raw := range listenerURIs(cfg.Listen, manifest.DefaultPort(id)) {
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		_, err = n.core.Listen(u, "")
		if u.Hostname() == "::" && (err != nil || ipv6Only()) {
			u.Host = net.JoinHostPort("0.0.0.0", u.Port())
			_, err = n.core.Listen(u, "")
		}
		if err != nil {
			return fmt.Errorf("listen %s: %w", raw, err)
		}
	}
	natCtx, cancelNAT := context.WithCancel(ctx)
	n.initNAT(natCtx)
	defer func() {
		n.mu.Lock()
		n.stopped = true
		cancelNAT()
		n.mu.Unlock()
		n.natWorkers.Wait()
		if n.mapping != nil {
			if err := n.mapping.Close(); err != nil {
				logger.Warnln("Removing port mappings:", err)
			}
		}
	}()
	n.wake = make(chan struct{}, 1)
	if err := n.syncServices(); err != nil {
		return err
	}
	n.svcMu.Lock()
	n.running = true // from now on a failed tun start is retried, never fatal
	n.svcMu.Unlock()
	idle, _ := time.ParseDuration(cfg.Links.DirectIdleTimeout)
	n.manager = linkmgr.New(n.core, n.self, cfg.Links.Persistent, idle, n.cache.Dial)
	n.manager.UseTraffic(traffic)
	n.manager.UsePush(n.pushDue, n.push)
	managerCtx, cancelManager := context.WithCancel(ctx)
	managerDone := make(chan struct{})
	n.mu.Lock()
	n.refreshRecords(time.Now())
	n.updateManager()
	n.mu.Unlock()
	go func() { defer close(managerDone); n.manager.Run(managerCtx) }()
	defer func() { cancelManager(); <-managerDone }()
	if cfg.Multicast.Enabled {
		n.beacons, err = beacon.Start(n.core, logger, cfg.Multicast, id, st.RootKeys, n.beaconPeer)
		if err != nil {
			return err
		}
	}
	n.core.SetManifestPushHandler(n.receivePush)
	n.core.SetExtHandler(n.receive)
	go func() {
		p := make([]byte, 65535)
		var w tunWriter
		for {
			count, err := n.rwc.Read(p)
			if err != nil {
				return
			}
			n.writeTun(&w, p[:count])
		}
	}()
	adm, err := n.startAdmin()
	if err != nil {
		return err
	}
	defer func() { _ = adm.Stop() }()

	var firewallChanges chan struct{}
	var firewallTick <-chan time.Time
	if n.firewall != nil {
		firewallChanges = make(chan struct{}, 1)
		firewallChanges <- struct{}{}
		watchCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			acl.WatchTables(watchCtx, id, firewallChanges, func(err error) { logger.Warnln("Firewall monitor:", err) })
		}()
		defer func() { cancel(); <-done }()
		poll := time.NewTicker(5 * time.Second)
		defer poll.Stop()
		firewallTick = poll.C
	}
	// Firewall, tun and DNS work runs on the service worker, never under n.mu.
	svcCtx, cancelServices := context.WithCancel(ctx)
	svcDone := make(chan struct{})
	go func() { defer close(svcDone); n.serviceWorker(svcCtx, firewallChanges, firewallTick) }()
	defer func() { cancelServices(); <-svcDone }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	// The links, tun, admin socket and service worker are up; the manifest
	// may still be pending (status shows it).
	if ready != nil {
		ready()
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-n.fatal:
			return err
		case k := <-n.manager.PunchRequests():
			n.mu.Lock()
			n.requestPunch(k)
			n.mu.Unlock()
		case now := <-tick.C:
			n.tick(now)
		}
	}
}

func ipv6Only() bool {
	data, _ := os.ReadFile("/proc/sys/net/ipv6/bindv6only")
	return strings.TrimSpace(string(data)) == "1"
}

func (n *runtimeNode) setView(m *manifest.Manifest, raw []byte) {
	v := &membership{members: map[string]manifest.Node{}, addresses: map[address.Address]ed25519.PublicKey{}, subnets: map[address.Subnet]ed25519.PublicKey{}, raw: raw, manifest: m}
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
			v.addresses[*address.NodeAddrForID(n.raw, id)] = k
			v.subnets[*address.NodeSubnetForID(n.raw, id)] = k
		}
		_, v.active = v.members[n.self]
	}
	n.view.Store(v)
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
