package core

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Arceliar/phony"
	"github.com/gologme/log"
	iwe "github.com/yggdrasil-network/yggdrasil-go/src/ironwood/encrypted"
	iwn "github.com/yggdrasil-network/yggdrasil-go/src/ironwood/network"
	iwt "github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/version"
)

// The Core object represents the Yggdrasil node. You should create a Core
// object for each Yggdrasil node you plan to run.
type Core struct {
	// This is the main data structure that holds everything else for a node
	// We're going to keep our own copy of the provided config - that way we can
	// guarantee that it will be covered by the mutex
	phony.Inbox
	*iwe.PacketConn
	ctx               context.Context
	cancel            context.CancelFunc
	identity          iwt.NodeIdentity
	routingMembership RoutingMembership
	secret            ed25519.PrivateKey
	public            ed25519.PublicKey
	links             links
	proto             protoHandler
	log               Logger
	config            struct {
		tls          *tls.Config // immutable after startup
		quicLiveness QUICLiveness
		//_peers             map[Peer]*linkInfo         // configurable after startup
		_listeners         map[ListenAddress]struct{}     // configurable after startup
		lookupIP           func(string) ([]net.IP, error) // yggtail: per-instance resolver override for tests.
		peerFilter         func(ip net.IP) bool           // immutable after startup
		nodeinfo           NodeInfo                       // immutable after startup
		nodeinfoPrivacy    NodeInfoPrivacy                // immutable after startup
		_allowedPublicKeys map[[32]byte]struct{}          // configurable after startup
		groupPassword      string                         // immutable after startup
	}
	sharedQUIC bool                      // yggtail: reuse listener sockets for outgoing QUIC.
	keyFilter  atomic.Pointer[KeyFilter] // yggtail: updatable membership policy.
	pathNotify func(ed25519.PublicKey)
	// yggtail: link authentication and inbound limits, immutable after startup.
	sessionNeighborMu sync.RWMutex
	sessionNeighbors  map[iwt.NodeID]sessionNeighbor
	sessionPolicy     SessionPolicy // yggtail: hybrid sessions selected at construction.
	authHandshake     bool
	maxInboundPerKey  int
	// yggtail: manifest push connections (yggtail_push.go).
	manifestPush bool
	pushHandler  atomic.Pointer[func(net.Conn, net.Addr)]
}

func New(cert *tls.Certificate, logger Logger, opts ...SetupOption) (*Core, error) {
	c := &Core{
		log: logger,
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if c.log == nil {
		// yggtail: initialize the logger before concurrent QUIC listener and dial activity.
		logger := log.New(io.Discard, "", 0)
		logger.SetCallDepth(2)
		c.log = logger
	}

	if name := version.BuildName(); name != "unknown" {
		c.log.Infoln("Build name:", name)
	}
	if version := version.BuildVersion(); version != "unknown" {
		c.log.Infoln("Build version:", version)
	}

	var err error
	c.config.quicLiveness = QUICLiveness{IdleTimeout: time.Minute, KeepAlive: 20 * time.Second}
	c.config._listeners = map[ListenAddress]struct{}{}
	c.config._allowedPublicKeys = map[[32]byte]struct{}{}
	for _, opt := range opts {
		switch opt.(type) {
		case Peer, ListenAddress:
			// We can't do peers yet as the links aren't set up.
			continue
		default:
			if err = c._applyOption(opt); err != nil {
				return nil, fmt.Errorf("failed to apply configuration option %T: %w", opt, err)
			}
		}
	}
	// yggtail: inline-key identities require an explicitly selected hybrid
	// session protocol, authenticated links and a matching certificate.
	if err := c.configureIdentity(cert); err != nil {
		return nil, err
	}

	if c.config.tls, err = c.generateTLSConfig(cert); err != nil {
		return nil, fmt.Errorf("error generating TLS config: %w", err)
	}
	keyXform := func(key ed25519.PublicKey) ed25519.PublicKey {
		return address.SubnetForKey(key).GetKey()
	}
	if address.NetworkSet() || c.identity.Suite().InlineKeySize() != 0 {
		// yggtail: scheme v2 addresses carry no key bits, so lookups use full keys.
		keyXform = func(key ed25519.PublicKey) ed25519.PublicKey { return key }
	}
	// yggtail: select the overlay session protocol at construction.
	sessionOptions := []iwn.Option{
		iwn.WithIdentity(c.identity),
		iwn.WithBloomTransform(keyXform),
		iwn.WithPeerMaxMessageSize(65535 * 2),
		iwn.WithPathNotify(c.doPathNotify),
		iwn.WithRoutingMembership(c.routingMembership.Member, c.routingMembership.NonmemberLimit),
	}
	if c.sessionPolicy != nil {
		c.PacketConn, err = iwe.NewHybridPacketConn(c.identity, c.hybridAdmission, sessionOptions...)
	} else {
		c.PacketConn, err = iwe.NewPacketConnWithPassword(c.secret, c.config.groupPassword, sessionOptions...)
	}
	if err != nil {
		return nil, fmt.Errorf("error creating encryption: %w", err)
	}

	c.proto.init(c)
	if err := c.links.init(c); err != nil {
		return nil, fmt.Errorf("error initialising links: %w", err)
	}
	for _, opt := range opts {
		switch opt.(type) {
		case Peer, ListenAddress:
			// Now do the peers and listeners.
			if err = c._applyOption(opt); err != nil {
				return nil, fmt.Errorf("failed to apply configuration option %T: %w", opt, err)
			}
		default:
			continue
		}
	}
	if err := c.proto.nodeinfo.setNodeInfo(c.config.nodeinfo, bool(c.config.nodeinfoPrivacy)); err != nil {
		return nil, fmt.Errorf("error setting node info: %w", err)
	}
	for listenaddr := range c.config._listeners {
		u, err := url.Parse(string(listenaddr))
		if err != nil {
			c.log.Errorf("Invalid listener URI %q specified, ignoring\n", listenaddr)
			continue
		}
		if _, err = c.links.listen(u, "", false); err != nil {
			c.log.Errorf("Failed to start listener %q: %s\n", listenaddr, err)
		}
	}
	return c, nil
}

func (c *Core) RetryPeersNow() {
	phony.Block(&c.links, func() {
		for _, l := range c.links._links {
			select {
			case l.kick <- struct{}{}:
			default:
			}
		}
	})
}

// Stop shuts down the Yggdrasil node.
func (c *Core) Stop() {
	phony.Block(c, func() {
		c.log.Infoln("Stopping...")
		_ = c._close()
		c.log.Infoln("Stopped")
	})
}

// This function is unsafe and should only be ran by the core actor.
func (c *Core) _close() error {
	c.cancel()
	c.SetExtHandler(nil) // yggtail: stop the ext worker pool.
	c.links.shutdown()
	err := c.Close()
	return err
}

func (c *Core) MTU() uint64 {
	const sessionTypeOverhead = 1
	MTU := min(c.PacketConn.MTU()-sessionTypeOverhead, 65535)
	return MTU
}

func (c *Core) ReadFrom(p []byte) (n int, from net.Addr, err error) {
	buf := allocBytes(int(c.PacketConn.MTU()))
	defer freeBytes(buf)
	for {
		bs := buf
		n, from, err = c.PacketConn.ReadFrom(bs)
		if err != nil {
			return 0, from, err
		}
		if n == 0 {
			continue
		}
		switch bs[0] {
		case typeSessionTraffic:
			// This is what we want to handle here
		case typeSessionProto:
			var key keyArray
			copy(key[:], from.(iwt.Addr))
			data := append([]byte(nil), bs[1:n]...)
			c.proto.handleProto(nil, key, data)
			continue
		default:
			continue
		}
		bs = bs[1:n]
		copy(p, bs)
		n = min(len(p), len(bs))
		return
	}
}

func (c *Core) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	buf := allocBytes(0)
	defer func() { freeBytes(buf) }()
	buf = append(buf, typeSessionTraffic)
	buf = append(buf, p...)
	n, err = c.PacketConn.WriteTo(buf, addr)
	if n > 0 {
		n -= 1
	}
	return
}

func (c *Core) doPathNotify(key ed25519.PublicKey) {
	c.Act(nil, func() {
		if c.pathNotify != nil {
			c.pathNotify(key)
		}
	})
}

func (c *Core) SetPathNotify(notify func(ed25519.PublicKey)) {
	c.Act(nil, func() {
		c.pathNotify = notify
	})
}

type Logger interface {
	Printf(string, ...any)
	Println(...any)
	Infof(string, ...any)
	Infoln(...any)
	Warnf(string, ...any)
	Warnln(...any)
	Errorf(string, ...any)
	Errorln(...any)
	Debugf(string, ...any)
	Debugln(...any)
	Traceln(...any)
}
