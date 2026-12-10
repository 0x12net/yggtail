package core

import (
	"crypto/ed25519"
	"fmt"
	"net"
	"net/url"
	"time"
)

func (c *Core) _applyOption(opt SetupOption) (err error) {
	switch v := opt.(type) {
	case SessionPolicy: // yggtail: hybrid session admission.
		c.sessionPolicy = v
	case RoutingMembership: // yggtail: advisory route accounting, not a routing membership filter.
		c.routingMembership = v
	case Identity:
		if v.NodeIdentity == nil {
			return fmt.Errorf("missing node identity")
		}
		c.identity = v.NodeIdentity
	case QUICLiveness:
		if v.KeepAlive <= 0 || v.IdleTimeout <= v.KeepAlive {
			return fmt.Errorf("QUIC liveness requires a positive keepalive interval shorter than the idle timeout")
		}
		c.config.quicLiveness = v
	case SharedQUIC: // yggtail: this option applies before listeners are created.
		c.sharedQUIC = bool(v)
	case AuthenticatedHandshake: // yggtail: links prove key possession.
		c.authHandshake = bool(v)
	case ManifestPush: // yggtail: offer the manifest push protocol on link listeners.
		c.manifestPush = bool(v)
	case MaxInboundPerKey: // yggtail: bound inbound links per authenticated key.
		if v < 0 {
			return fmt.Errorf("MaxInboundPerKey must not be negative")
		}
		c.maxInboundPerKey = int(v)
	case Peer:
		u, err := url.Parse(v.URI)
		if err != nil {
			return fmt.Errorf("unable to parse peering URI: %w", err)
		}
		err = c.links.add(u, v.SourceInterface, linkTypePersistent)
		switch err {
		case ErrLinkAlreadyConfigured:
			// Don't return this error, otherwise we'll panic at startup
			// if there are multiple of the same peer configured
			return nil
		default:
			return err
		}
	case ListenAddress:
		c.config._listeners[v] = struct{}{}
	case KeyFilter: // yggtail: require authenticated network membership.
		c.SetKeyFilter(v)
	case ExtFilter: // yggtail: drop ext messages from non-members before any per-sender state.
		c.proto.extFilter = v
	case PeerFilter:
		c.config.peerFilter = v
	case NodeInfo:
		c.config.nodeinfo = v
	case NodeInfoPrivacy:
		c.config.nodeinfoPrivacy = v
	case AllowedPublicKey:
		pk := [32]byte{}
		copy(pk[:], v)
		c.config._allowedPublicKeys[pk] = struct{}{}
	case GroupPassword:
		c.config.groupPassword = string(v)
	}
	return
}

type SetupOption interface {
	isSetupOption()
}

type ListenAddress string
type Peer struct {
	URI             string
	SourceInterface string
}
type NodeInfo map[string]any
type NodeInfoPrivacy bool
type AllowedPublicKey ed25519.PublicKey
type PeerFilter func(net.IP) bool
type GroupPassword string

func (a ListenAddress) isSetupOption()    {}
func (a Peer) isSetupOption()             {}
func (a NodeInfo) isSetupOption()         {}
func (a NodeInfoPrivacy) isSetupOption()  {}
func (a AllowedPublicKey) isSetupOption() {}
func (a PeerFilter) isSetupOption()       {}
func (a GroupPassword) isSetupOption()    {}

// yggtail: KeyFilter authorizes authenticated inbound, outbound and local peers.
type KeyFilter func(key ed25519.PublicKey, inbound bool) bool

func (KeyFilter) isSetupOption() {}

func (c *Core) SetKeyFilter(f KeyFilter) {
	if f == nil {
		c.keyFilter.Store(nil)
	} else {
		c.keyFilter.Store(&f)
	}
}

// SharedQUIC reuses the configured listen sockets for outgoing QUIC and probe packets.
// yggtail: enable NAT traversal for an explicitly configured mesh.
type SharedQUIC bool

func (SharedQUIC) isSetupOption() {}

// AuthenticatedHandshake makes each link prove possession of its key over fresh
// nonces, bound to the TLS channel (yggtail; incompatible with peers without it).
type AuthenticatedHandshake bool

func (AuthenticatedHandshake) isSetupOption() {}

// MaxInboundPerKey closes inbound links beyond this many per peer key after the
// handshake; zero means no limit. yggtail: bound per-member resource use.
type MaxInboundPerKey int

func (MaxInboundPerKey) isSetupOption() {}

// QUICLiveness controls how an established transport detects an unreachable peer.
type QUICLiveness struct {
	IdleTimeout time.Duration
	KeepAlive   time.Duration
}

func (QUICLiveness) isSetupOption() {}
