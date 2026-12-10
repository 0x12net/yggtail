package core

import (
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"reflect"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

// Identity selects the routing and link identity at construction.
type Identity struct{ types.NodeIdentity }

func (Identity) isSetupOption() {}

// RoutingMembership limits routing entries attributed to each neighbor when
// their announced ID is missing from the manifest. It does not filter routes.
type RoutingMembership struct {
	Member         func(types.NodeID) bool
	NonmemberLimit int
}

func (RoutingMembership) isSetupOption() {}

func (c *Core) configureIdentity(cert *tls.Certificate) error {
	if cert == nil || cert.PrivateKey == nil {
		return fmt.Errorf("no private key supplied")
	}
	secret, ed := cert.PrivateKey.(ed25519.PrivateKey)
	if ed && len(secret) != ed25519.PrivateKeySize {
		return fmt.Errorf("private key is incorrect length")
	}
	if c.identity == nil {
		if !ed {
			return fmt.Errorf("private key must be ed25519 without an explicit identity")
		}
		var err error
		c.identity, err = types.NewEd25519Identity(secret)
		if err != nil {
			return err
		}
	}
	if value := reflect.ValueOf(c.identity); value.Kind() == reflect.Pointer && value.IsNil() {
		return fmt.Errorf("missing node identity")
	}
	suite := c.identity.Suite()
	id, valid := suite.ID(c.identity.PublicBytes())
	if !valid {
		return types.ErrBadKey
	}
	if suite.InlineKeySize() != 0 {
		if c.sessionPolicy == nil || !c.authHandshake {
			return fmt.Errorf("inline-key identity requires hybrid sessions and authenticated links")
		}
		if c.config.groupPassword != "" {
			return fmt.Errorf("group password unsupported by hybrid sessions")
		}
	} else if !ed {
		return fmt.Errorf("private key must be ed25519")
	}
	signer, ok := cert.PrivateKey.(crypto.Signer)
	if !ok || reflect.ValueOf(signer).Kind() == reflect.Pointer && reflect.ValueOf(signer).IsNil() {
		return fmt.Errorf("certificate private key cannot sign")
	}
	certID, ok := suite.CertificateID(signer.Public())
	if !ok || certID != id {
		return fmt.Errorf("certificate private key differs from the selected identity")
	}
	if suite.InlineKeySize() != 0 {
		if len(cert.Certificate) == 0 {
			return fmt.Errorf("missing identity certificate")
		}
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return err
		}
		if err = checkIdentityCertificate(leaf, suite, id); err != nil {
			return err
		}
	}
	c.secret = secret
	c.public = ed25519.PublicKey(id[:])
	return nil
}

func checkIdentityCertificate(cert *x509.Certificate, suite types.IdentitySuite, id types.NodeID) error {
	got, valid := suite.CertificateID(cert.PublicKey)
	if !valid || got != id {
		return fmt.Errorf("certificate public key differs from the expected identity")
	}
	return cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
}

const metadataContext = "yggtail-link-metadata-v1"
const metadataContextMLDSA = "yggtail-link-metadata-v2"

func metadataIdentityContext(suite types.IdentitySuite) string {
	if suite.InlineKeySize() != 0 {
		return metadataContextMLDSA
	}
	return metadataContext
}

func (c *Core) inlineIdentity() bool {
	return c.identity != nil && c.identity.Suite().InlineKeySize() != 0
}

func (c *Core) encryptedLinkScheme(scheme string) bool {
	return !c.inlineIdentity() || scheme == "tls" || scheme == "quic"
}

func (m *version_metadata) signerPublic() []byte {
	if len(m.inlineKey) > 0 {
		return m.inlineKey
	}
	return m.publicKey
}

// SessionPolicy enables hybrid sessions and authorizes a peer and its traffic.
// A nil subtype asks for handshake admission; data identifies a TUN packet.
// Non-data traffic outside the ext protocol is authorized as ordinary traffic.
type SessionPolicy func(peer types.NodeID, outgoing bool, subtype *byte, data bool, neighbor, outboundNeighbor bool) bool

func (SessionPolicy) isSetupOption() {}

func (c *Core) hybridAdmission(peer types.NodeID, outgoing bool, plain []byte) bool {
	neighbor, outboundNeighbor := c.sessionNeighbor(peer)
	if len(plain) == 0 {
		return c.sessionPolicy(peer, outgoing, nil, false, neighbor, outboundNeighbor)
	}
	if len(plain) >= 3 && plain[0] == typeSessionProto && plain[1] == typeProtoExt {
		return c.sessionPolicy(peer, outgoing, &plain[2], false, neighbor, outboundNeighbor)
	}
	return c.sessionPolicy(peer, outgoing, nil, true, neighbor, outboundNeighbor)
}

type sessionNeighbor struct{ inbound, outbound int }

func (c *Core) sessionNeighbor(peer types.NodeID) (bool, bool) {
	c.sessionNeighborMu.RLock()
	defer c.sessionNeighborMu.RUnlock()
	entry := c.sessionNeighbors[peer]
	return entry.inbound+entry.outbound > 0, entry.outbound > 0
}

func (c *Core) updateSessionNeighbor(peer types.NodeID, inbound bool, delta int) {
	c.sessionNeighborMu.Lock()
	defer c.sessionNeighborMu.Unlock()
	if c.sessionNeighbors == nil {
		c.sessionNeighbors = make(map[types.NodeID]sessionNeighbor)
	}
	entry := c.sessionNeighbors[peer]
	if inbound {
		entry.inbound += delta
	} else {
		entry.outbound += delta
	}
	if entry.inbound+entry.outbound == 0 {
		delete(c.sessionNeighbors, peer)
	} else {
		c.sessionNeighbors[peer] = entry
	}
}
