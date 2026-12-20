package core

// yggtail: authenticated link handshake (section 11, item 10) and the
// per-key inbound link limit (item 1).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"io"
	"net"
)

const (
	linkNonceSize    = 32
	linkBindingSize  = 32
	linkProofContext = "yggtail-link-v1"
	linkBindingLabel = "EXPORTER-yggtail-link-v1"

	// authProtocolVersionMinor is advertised with AuthenticatedHandshake. The
	// high bit never collides with an upstream minor version, so upstream nodes
	// and yggtail builds without the handshake reject the version (and are
	// rejected) before any proof is exchanged.
	authProtocolVersionMinor  = ProtocolVersionMinor | 0x8000
	mlDSAProtocolVersionMinor = ProtocolVersionMinor | 0xD000 // yggtail: routing proof references.
	mlDSALinkContext          = "yggtail-link-v2"
	mlDSALinkBindingLabel     = "EXPORTER-yggtail-link-v2"
)

const ErrHandshakeMissingNonce = handshakeError("remote side did not send a handshake nonce")
const ErrHandshakeInvalidProof = handshakeError("remote side failed to prove its key for this channel")
const ErrLinkTooManyInbound = linkError("too many inbound links for this key")

func (c *Core) baseMetadata() version_metadata {
	m := version_getBaseMetadata()
	if c.inlineIdentity() {
		m.minorVer = mlDSAProtocolVersionMinor
	} else if c.authHandshake {
		m.minorVer = authProtocolVersionMinor
	}
	return m
}

// linkBindingForIdentity returns a TLS exporter of the link's channel, so a proof made for
// one TLS session is useless in any other. Transports without TLS bind to zeros.
func linkBindingForIdentity(conn net.Conn, label string, requireHybrid bool, suite types.IdentitySuite, peer *version_metadata) ([]byte, error) {
	var state tls.ConnectionState
	switch c := conn.(type) {
	case *tls.Conn:
		if err := c.Handshake(); err != nil {
			return nil, err
		}
		state = c.ConnectionState()
	case *linkQUICStream:
		state = c.Conn.ConnectionState().TLS
	default:
		if requireHybrid {
			return nil, ErrHandshakeInvalidProof
		}
		return make([]byte, linkBindingSize), nil
	}
	if requireHybrid {
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
			return nil, ErrHandshakeInvalidProof
		}
		// A dialer sees the listener's certificate. Its pinned node ID must
		// agree with the authenticated metadata; clients prove their identity
		// with the exporter-bound signature instead of a client certificate.
		if peer != nil {
			if len(state.PeerCertificates) == 0 {
				return nil, ErrHandshakeInvalidProof
			}
			if err := checkIdentityCertificate(state.PeerCertificates[0], suite, types.NodeID(peer.publicKey)); err != nil {
				return nil, err
			}
		}
	}
	return state.ExportKeyingMaterial(label, nil, linkBindingSize)
}

func linkProofMessageContext(context string, role byte, binding []byte, dialer, listener *version_metadata) []byte {
	msg := make([]byte, 0, len(context)+2+linkBindingSize+2*linkNonceSize+2*ed25519.PublicKeySize)
	msg = append(msg, context...)
	msg = append(msg, 0, role)
	msg = append(msg, binding...)
	msg = append(msg, dialer.nonce...)
	msg = append(msg, listener.nonce...)
	msg = append(msg, dialer.publicKey...)
	return append(msg, listener.publicKey...)
}

// authenticate exchanges proofs after both metadata blocks. Each side signs
// the channel binding and both nonces and keys under its role, and verifies
// the peer's proof under the opposite role.
//
// The listener proves its key only after the dialer did: it reads the
// dialer's proof, verifies it whatever key is claimed, then applies
// KeyFilter to that key, and only then signs and sends its own. A claim
// without a valid proof therefore always ends the same way, with the same
// work and no bytes sent, so a stranger cannot test whether a key it does
// not own is a member (section 15 item 129). The dialer applies KeyFilter
// to the listener's key before it signs; with inline identities only after
// the channel binding checked the listener's TLS certificate against that
// key, so the filter sees a proven key there too.
func (l *links) authenticate(conn *linkConn, inbound bool, ours, theirs *version_metadata) error {
	if len(theirs.nonce) != linkNonceSize {
		return ErrHandshakeMissingNonce
	}
	suite := l.core.identity.Suite()
	context, label := linkProofContext, linkBindingLabel
	var peerCertificate *version_metadata
	if l.core.inlineIdentity() {
		context, label = mlDSALinkContext, mlDSALinkBindingLabel
		if !inbound {
			peerCertificate = theirs
		}
	}
	binding, err := linkBindingForIdentity(conn.Conn, label, l.core.inlineIdentity(), suite, peerCertificate)
	if err != nil {
		return fmt.Errorf("channel binding: %w", err)
	}
	if !inbound {
		if err := l.checkClaimedKey(theirs.publicKey, false); err != nil {
			return err
		}
	}
	dialer, listener, role := ours, theirs, byte(0)
	if inbound {
		dialer, listener, role = theirs, ours, 1
	}
	verify := func() error {
		proof := make([]byte, suite.SignatureSize())
		if _, err := io.ReadFull(conn, proof); err != nil {
			return fmt.Errorf("read handshake proof: %w", err)
		}
		if !suite.Verify(types.NodeID(theirs.publicKey), theirs.signerPublic(), context, linkProofMessageContext(context, 1-role, binding, dialer, listener), proof) {
			return ErrHandshakeInvalidProof
		}
		return nil
	}
	if inbound {
		if err := verify(); err != nil {
			return err
		}
		if err := l.checkClaimedKey(theirs.publicKey, true); err != nil {
			return err
		}
	}
	proof, err := l.core.identity.Sign(context, linkProofMessageContext(context, role, binding, dialer, listener))
	if err != nil {
		return fmt.Errorf("sign handshake proof: %w", err)
	}
	if len(proof) != suite.SignatureSize() {
		return ErrHandshakeInvalidProof
	}
	if n, err := conn.Write(proof); err != nil || n != len(proof) {
		if err == nil {
			err = io.ErrShortWrite
		}
		return fmt.Errorf("write handshake proof: %w", err)
	}
	if inbound {
		return nil
	}
	return verify()
}

// checkClaimedKey applies KeyFilter to the peer's key before this side
// signs its proof, so a key the filter refuses costs no signature (audit
// finding S-12): outbound to the claim, inbound to the key the dialer just
// proved. The filter runs again in links.handler. A claim of our own key is
// refused at once inbound; outbound it is left to the proof, because
// ErrLinkToSelf ends redialing and must not follow from a claim.
func (l *links) checkClaimedKey(key ed25519.PublicKey, inbound bool) error {
	if key.Equal(l.core.public) {
		if inbound {
			return ErrLinkToSelf
		}
		return nil
	}
	if f := l.core.keyFilter.Load(); f != nil && !(*f)(key, inbound) {
		return errors.New("key not allowed")
	}
	return nil
}

// _inboundOverLimit reports whether the inbound links carrying key, including
// the one being admitted, exceed MaxInboundPerKey. Runs in the links actor.
func (l *links) _inboundOverLimit(key ed25519.PublicKey) bool {
	if l.core.maxInboundPerKey <= 0 {
		return false
	}
	var n int
	for _, state := range l._links {
		if state.linkType == linkTypeIncoming && state._conn != nil && bytes.Equal(state._conn.remoteKey, key) {
			n++
		}
	}
	return n > l.core.maxInboundPerKey
}
