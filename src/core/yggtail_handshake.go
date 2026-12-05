package core

// yggtail: authenticated link handshake (PLAN.md section 11, item 10) and the
// per-key inbound link limit (item 1).

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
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
	authProtocolVersionMinor = ProtocolVersionMinor | 0x8000
)

const ErrHandshakeMissingNonce = handshakeError("remote side did not send a handshake nonce")
const ErrHandshakeInvalidProof = handshakeError("remote side failed to prove its key for this channel")
const ErrLinkTooManyInbound = linkError("too many inbound links for this key")

func (c *Core) baseMetadata() version_metadata {
	m := version_getBaseMetadata()
	if c.authHandshake {
		m.minorVer = authProtocolVersionMinor
	}
	return m
}

// linkBinding returns a TLS exporter of the link's channel, so a proof made for
// one TLS session is useless in any other. Transports without TLS bind to zeros.
func linkBinding(conn net.Conn) ([]byte, error) {
	var state tls.ConnectionState
	switch c := conn.(type) {
	case *tls.Conn:
		// A server-side conn handshakes lazily; the exporter needs it finished.
		if err := c.Handshake(); err != nil {
			return nil, err
		}
		state = c.ConnectionState()
	case *linkQUICStream:
		state = c.Conn.ConnectionState().TLS
	default:
		return make([]byte, linkBindingSize), nil
	}
	return state.ExportKeyingMaterial(linkBindingLabel, nil, linkBindingSize)
}

func linkProofMessage(role byte, binding []byte, dialer, listener *version_metadata) []byte {
	msg := make([]byte, 0, len(linkProofContext)+2+linkBindingSize+2*linkNonceSize+2*ed25519.PublicKeySize)
	msg = append(msg, linkProofContext...)
	msg = append(msg, 0, role)
	msg = append(msg, binding...)
	msg = append(msg, dialer.nonce...)
	msg = append(msg, listener.nonce...)
	msg = append(msg, dialer.publicKey...)
	return append(msg, listener.publicKey...)
}

// authenticate exchanges proofs after both metadata blocks: each side signs the
// channel binding and both nonces and keys under its role, and verifies the
// peer's proof under the opposite role.
func (l *links) authenticate(conn *linkConn, inbound bool, ours, theirs *version_metadata) error {
	if len(theirs.nonce) != linkNonceSize {
		return ErrHandshakeMissingNonce
	}
	binding, err := linkBinding(conn.Conn)
	if err != nil {
		return fmt.Errorf("channel binding: %w", err)
	}
	dialer, listener, role := ours, theirs, byte(0)
	if inbound {
		dialer, listener, role = theirs, ours, 1
	}
	proof := ed25519.Sign(l.core.secret, linkProofMessage(role, binding, dialer, listener))
	if _, err := conn.Write(proof); err != nil {
		return fmt.Errorf("write handshake proof: %w", err)
	}
	if _, err := io.ReadFull(conn, proof); err != nil {
		return fmt.Errorf("read handshake proof: %w", err)
	}
	if !ed25519.Verify(theirs.publicKey, linkProofMessage(1-role, binding, dialer, listener), proof) {
		return ErrHandshakeInvalidProof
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
