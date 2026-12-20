package node

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/linkmgr"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/trust"
	"golang.org/x/sys/unix"
)

// errNotJoined is returned when the state directory lacks the files of `yggtail join`.
var errNotJoined = errors.New("node is not joined, use yggtail join")

// Run runs the node of network id until ctx ends; ready, if not nil, is
// called once the node serves its admin socket.
//
// Each step below starts one subsystem and, when it holds something, returns
// the function that stops it; Run defers those in start order, so shutdown
// runs them in reverse (doc.go, "Startup and shutdown").
func Run(ctx context.Context, id string, cfg config.Config, stateDir string, bootstrap []string, logger core.Logger, ready func()) error {
	rawID, ok := manifest.RawID(id)
	if !ok {
		return errors.New("invalid network id")
	}
	lock, err := lockInstance(stateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	key, err := loadNodeKey(stateDir, logger)
	if err != nil {
		return err
	}
	store, st, m, envelope, err := openTrust(stateDir, id, logger)
	if err != nil {
		return err
	}
	cert, err := upstream.NewIdentityCertificate(key.PrivateKey(), key.ID())
	if err != nil {
		return err
	}
	address.SetNetwork(rawID)
	n := &runtimeNode{id: id, dir: stateDir, cfg: cfg, self: key.IDHex(), store: store, log: logger, peers: map[string]bool{}, offers: map[string]offer{}, requests: map[string]*request{}, fatal: make(chan error, 1)}
	n.raw = rawID
	if err := n.prepare(key, m, envelope, bootstrap); err != nil {
		return err
	}
	if err := n.startCore(cert, key); err != nil {
		return err
	}
	defer n.stopCore()
	traffic := n.startOverlay()
	if err := n.listen(); err != nil {
		return err
	}
	defer n.startNAT(ctx)()
	if err := n.startServices(); err != nil {
		return err
	}
	defer n.startLinks(ctx, traffic)()
	if err := n.startBeacons(st.RootKeys); err != nil {
		return err
	}
	n.startHandlers()
	adm, err := n.startAdmin()
	if err != nil {
		return err
	}
	defer func() { _ = adm.Stop() }()
	changes, poll, stopWatch := n.watchFirewall(ctx)
	defer stopWatch()
	defer n.startServiceWorker(ctx, changes, poll)()
	return n.loop(ctx, ready)
}

// lockInstance takes the exclusive lock of the state directory; the caller
// closes the returned file to release it.
func lockInstance(stateDir string) (*os.File, error) {
	lock, err := os.OpenFile(filepath.Join(stateDir, ".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNotJoined
	}
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock instance: %w", err)
	}
	return lock, nil
}

// loadNodeKey loads node.key and warns when others can read it.
func loadNodeKey(stateDir string, logger core.Logger) (*keys.MLDSA65Identity, error) {
	keyPath := filepath.Join(stateDir, "node.key")
	if info, err := os.Stat(keyPath); err == nil && info.Mode().Perm()&0077 != 0 {
		logger.Warnln("Private key permissions should be 0600:", keyPath)
	}
	key, err := keys.LoadMLDSA65(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNotJoined
	}
	return key, err
}

// openTrust opens the trust store of network id and returns it with its
// snapshot: the state, the stored manifest (nil if none) and its envelope.
func openTrust(stateDir, id string, logger core.Logger) (*trust.Store, trust.State, *manifest.Manifest, []byte, error) {
	store, err := trust.Open(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, trust.State{}, nil, nil, errNotJoined
	}
	if err != nil {
		return nil, trust.State{}, nil, nil, err
	}
	if err := store.Ignored(); err != nil {
		logger.Warnln("Ignoring stored manifest, starting in pending:", err)
	}
	st, m, envelope := store.Snapshot()
	if st.ID != id {
		return nil, trust.State{}, nil, nil, errors.New("trust id differs from instance id")
	}
	return store, st, m, envelope, nil
}

// prepare loads the view, the peer cache and the cached records, and refuses
// host conflicts before installing the deny-all table; nothing it does needs
// undoing when a later step fails, except the table and the mesh routing,
// which startCore removes.
func (n *runtimeNode) prepare(key *keys.MLDSA65Identity, m *manifest.Manifest, envelope []byte, bootstrap []string) error {
	// Every network of this machine is an overlay range, never an underlay address.
	overlay.Set(overlay.Scan(filepath.Dir(n.dir), n.id))
	n.nextOverlay = time.Now().Add(time.Minute)
	n.warmup = make(map[string]time.Time)
	n.setView(m, envelope)
	if err := n.loadCache(bootstrap); err != nil {
		return err
	}
	if err := n.checkRoute(); err != nil {
		return err
	}
	if err := n.prepareFirewall(); err != nil {
		return err
	}
	if err := n.installMeshRouting(); err != nil {
		if n.firewall != nil {
			_ = n.firewall.Remove()
		}
		return err
	}
	n.initRecords(key)
	return nil
}

// startCore creates core with the node's filters. On failure it removes the
// deny-all table, since no stopCore will run.
func (n *runtimeNode) startCore(cert *tls.Certificate, key *keys.MLDSA65Identity) error {
	// A standby relay must also detect a silent neighbor when no mesh payload is
	// crossing their QUIC link. Allow one keepalive interval plus the three
	// seconds Ironwood allows an active peer to respond. QUIC extends the idle
	// deadline to at least three probe timeouts on high-latency paths.
	c, err := core.New(cert, n.log, core.Identity{NodeIdentity: key}, core.SharedQUIC(true),
		core.QUICLiveness{IdleTimeout: 4 * time.Second, KeepAlive: time.Second},
		core.KeyFilter(n.allowKey), core.ExtFilter(n.allowExt), core.SessionPolicy(n.allowSession),
		core.RoutingMembership{Member: func(id types.NodeID) bool { return n.member(hex.EncodeToString(id[:])) }, NonmemberLimit: 256}, core.PeerFilter(peerAllowed), core.NodeInfoPrivacy(true),
		core.AuthenticatedHandshake(true), core.MaxInboundPerKey(maxInboundPerKey), core.ManifestPush(true))
	n.core = c
	if err != nil {
		_ = n.removeMeshRouting()
		if n.firewall != nil {
			_ = n.firewall.Remove()
		}
		return err
	}
	return nil
}

// stopCore is the last shutdown step: it detaches the handlers, closes the
// beacons, brings DNS, tun and the table down (the service worker has
// stopped), stops core and saves the peer cache.
func (n *runtimeNode) stopCore() {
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
		n.log.Errorln("Saving peer cache:", err)
	}
}

// startOverlay attaches ipv6rwc to core with resolvers and a source filter
// that read the membership view; the returned traffic marks the members
// that carry packets, for linkmgr.
func (n *runtimeNode) startOverlay() *linkmgr.Traffic {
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
	return traffic
}

// listen opens the configured listeners; a dual-stack "::" falls back to
// 0.0.0.0 when it fails or the kernel keeps IPv6 sockets IPv6-only.
func (n *runtimeNode) listen() error {
	for _, raw := range listenerURIs(n.cfg.Listen, manifest.DefaultPort(n.id)) {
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
	return nil
}

// startNAT starts port mapping and the non-QUIC readers; the returned
// function stops the NAT workers and removes the port mappings.
func (n *runtimeNode) startNAT(ctx context.Context) func() {
	natCtx, cancelNAT := context.WithCancel(ctx)
	n.initNAT(natCtx)
	return func() {
		n.mu.Lock()
		n.stopped = true
		cancelNAT()
		n.mu.Unlock()
		n.natWorkers.Wait()
		if n.mapping != nil {
			if err := n.mapping.Close(); err != nil {
				n.log.Warnln("Removing port mappings:", err)
			}
		}
	}
}

// startServices runs the first service pass on the calling goroutine: the
// ACL, tun when active and DNS. Its failure is fatal; afterwards a failed tun
// start is retried by the service worker.
func (n *runtimeNode) startServices() error {
	n.wake = make(chan struct{}, 1)
	if err := n.syncServices(); err != nil {
		return err
	}
	n.svcMu.Lock()
	n.running = true // from now on a failed tun start is retried, never fatal
	n.svcMu.Unlock()
	return nil
}

// startLinks creates linkmgr, gives it the records and hints and runs it;
// the returned function stops it and waits for it.
func (n *runtimeNode) startLinks(ctx context.Context, traffic *linkmgr.Traffic) func() {
	idle, _ := time.ParseDuration(n.cfg.Links.DirectIdleTimeout)
	n.manager = linkmgr.New(n.core, n.self, n.cfg.Links.Persistent, idle, n.cache.Dial)
	n.manager.UseTraffic(traffic)
	n.manager.UsePush(n.pushDue, n.push)
	managerCtx, cancelManager := context.WithCancel(ctx)
	managerDone := make(chan struct{})
	n.mu.Lock()
	n.refreshRecords(time.Now())
	n.updateManager()
	n.mu.Unlock()
	go func() { defer close(managerDone); n.manager.Run(managerCtx) }()
	return func() { cancelManager(); <-managerDone }
}

// startBeacons starts multicast beacons when enabled; stopCore closes them.
func (n *runtimeNode) startBeacons(roots []keys.RootID) error {
	if !n.cfg.Multicast.Enabled {
		return nil
	}
	var err error
	n.beacons, err = beacon.Start(n.core, n.log, n.cfg.Multicast, n.id, roots, n.beaconPeer)
	return err
}

// startHandlers takes manifest pushes and ext messages from core and copies
// overlay packets to tun; stopCore detaches the handlers, and the copy ends
// when core stops.
func (n *runtimeNode) startHandlers() {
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
}

// watchFirewall starts the table monitor and the drift poll when the
// firewall is on; changes holds one queued event so the worker checks the
// table once at start. The returned function stops both.
func (n *runtimeNode) watchFirewall(ctx context.Context) (changes chan struct{}, poll <-chan time.Time, stop func()) {
	if n.firewall == nil {
		return nil, nil, func() {}
	}
	changes = make(chan struct{}, 1)
	changes <- struct{}{}
	watchCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		acl.WatchTables(watchCtx, n.id, changes, func(err error) { n.log.Warnln("Firewall monitor:", err) })
	}()
	ticker := time.NewTicker(5 * time.Second)
	// The poll stops before the monitor, as two defers in this order did.
	return changes, ticker.C, func() { ticker.Stop(); cancel(); <-done }
}

// startServiceWorker runs the service worker; the returned function stops
// it after its pass in progress.
func (n *runtimeNode) startServiceWorker(ctx context.Context, changes <-chan struct{}, poll <-chan time.Time) func() {
	// Firewall, tun and DNS work runs on the service worker, never under n.mu.
	svcCtx, cancelServices := context.WithCancel(ctx)
	svcDone := make(chan struct{})
	go func() { defer close(svcDone); n.serviceWorker(svcCtx, changes, poll) }()
	return func() { cancelServices(); <-svcDone }
}

// loop calls ready and drives the tick and the punch requests of linkmgr
// until ctx ends or a subsystem fails fatally.
func (n *runtimeNode) loop(ctx context.Context, ready func()) error {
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
