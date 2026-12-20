package core

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

func mlDSAIdentity(t *testing.T) (*keys.MLDSA65Identity, *tls.Certificate) {
	t.Helper()
	key, err := keys.GenerateMLDSA65()
	require_NoError(t, err)
	cert, err := config.NewIdentityCertificate(key.PrivateKey(), key.ID())
	require_NoError(t, err)
	return key, cert
}

func allowMLDSASession(_ types.NodeID, _ bool, _ *byte, _ bool, _, _ bool) bool { return true }

func newMLDSACore(t *testing.T, opts ...SetupOption) *Core {
	t.Helper()
	key, cert := mlDSAIdentity(t)
	base := []SetupOption{Identity{key}, AuthenticatedHandshake(true), SessionPolicy(allowMLDSASession), RoutingMembership{Member: func(types.NodeID) bool { return true }, NonmemberLimit: 256}}
	c, err := New(cert, nil, append(base, opts...)...)
	require_NoError(t, err)
	if c.NodeID() != key.ID() {
		t.Fatal("node ID differs from certificate identity")
	}
	t.Cleanup(c.Stop)
	return c
}

func TestMLDSAIdentityRequiresMatchingCertificateAndHybrid(t *testing.T) {
	key, cert := mlDSAIdentity(t)
	other, otherCert := mlDSAIdentity(t)
	edCert := config.GenerateConfig().Certificate
	validOpts := []SetupOption{AuthenticatedHandshake(true), SessionPolicy(allowMLDSASession)}
	wrongLeaf := *cert
	wrongLeaf.Certificate = otherCert.Certificate
	for _, tc := range []struct {
		name string
		cert *tls.Certificate
		opts []SetupOption
	}{
		{"unknown suite", cert, nil},
		{"legacy session", cert, []SetupOption{Identity{key}, AuthenticatedHandshake(true)}},
		{"unauthenticated link", cert, []SetupOption{Identity{key}, SessionPolicy(allowMLDSASession)}},
		{"wrong signer", otherCert, append(append([]SetupOption{}, validOpts...), Identity{key})},
		{"wrong certificate leaf", &wrongLeaf, append(append([]SetupOption{}, validOpts...), Identity{key})},
		{"classical cert", edCert, append(append([]SetupOption{}, validOpts...), Identity{key})},
		{"wrong selected identity", cert, append(append([]SetupOption{}, validOpts...), Identity{other})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if c, err := New(tc.cert, nil, tc.opts...); err == nil {
				c.Stop()
				t.Fatal("invalid core accepted")
			}
		})
	}
}

func TestMLDSALinksAndPush(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server := newMLDSACore(t, ManifestPush(true), SharedQUIC(true))
			client := newMLDSACore(t, SharedQUIC(true))
			gotPush := make(chan []byte, 4)
			server.SetManifestPushHandler(func(conn net.Conn, _ net.Addr) {
				raw, ok, err := ReadManifestPush(conn)
				if err != nil || !ok {
					t.Error("read push", err)
					return
				}
				gotPush <- raw
				_, _ = conn.Write([]byte{1})
			})
			listener, err := server.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			u := &url.URL{Scheme: scheme, Host: listener.Addr().String()}
			buf := bytes.Repeat([]byte("x"), MaxPushedEnvelope)
			if verdict, err := client.PushManifest(t.Context(), u, server.PublicKey(), buf); err != nil || verdict != 1 {
				t.Fatal("node push", verdict, err)
			}
			if raw := <-gotPush; !bytes.Equal(raw, buf) {
				t.Fatal("wrong push body")
			}
			if verdict, err := DialManifestPushWithSuite(t.Context(), u, server.NodeID(), []byte("admin"), keys.MLDSA65Suite{}); err != nil || verdict != 1 {
				t.Fatal("admin push", verdict, err)
			}
			<-gotPush
			wrong := server.NodeID()
			wrong[0] ^= 1
			if _, err := client.PushManifest(t.Context(), u, ed25519.PublicKey(wrong[:]), []byte("bad")); err == nil {
				t.Fatal("node push accepted wrong pin")
			}
			if _, err := DialManifestPushWithSuite(t.Context(), u, wrong, []byte("bad"), keys.MLDSA65Suite{}); err == nil {
				t.Fatal("admin push accepted wrong pin")
			}
			if _, err := DialManifestPush(t.Context(), u, server.PublicKey(), []byte("bad")); err == nil {
				t.Fatal("classical push suite accepted ML-DSA cert")
			}
			select {
			case <-gotPush:
				t.Fatal("wrong identity received envelope")
			default:
			}
			u.RawQuery = "key=" + hex.EncodeToString(server.PublicKey())
			require_NoError(t, client.CallPeer(u, ""))
			deadline := time.Now().Add(5 * time.Second)
			for authenticatedLinks(server, client.PublicKey(), true) != 1 || authenticatedLinks(client, server.PublicKey(), false) != 1 {
				if time.Now().After(deadline) {
					t.Fatal("ML-DSA link did not establish")
				}
				time.Sleep(10 * time.Millisecond)
			}
			ext := make(chan []byte, 1)
			server.SetExtHandler(func(from ed25519.PublicKey, sub byte, body []byte) {
				if !from.Equal(client.PublicKey()) || sub != 3 {
					t.Error("wrong application source")
					return
				}
				ext <- bytes.Clone(body)
			})
			go func() { _, _, _ = server.ReadFrom(make([]byte, 64)) }()
			go func() { _, _, _ = client.ReadFrom(make([]byte, 64)) }()
			require_NoError(t, client.SendExt(server.PublicKey(), 3, []byte("hybrid")))
			select {
			case body := <-ext:
				if string(body) != "hybrid" {
					t.Fatal("wrong ext payload")
				}
			case <-time.After(8 * time.Second):
				t.Fatal("ML-DSA hybrid session did not deliver")
			}
		})
	}
}

func TestMLDSARejectsClassicalLinks(t *testing.T) {
	ml := newMLDSACore(t)
	for _, scheme := range []string{"tcp", "ws", "wss", "unix", "socks"} {
		u := &url.URL{Scheme: scheme, Host: "127.0.0.1:1"}
		if _, err := ml.Listen(u, ""); err == nil {
			t.Errorf("accepted listener %s", scheme)
		}
		if err := ml.CallPeer(u, ""); err == nil {
			t.Errorf("accepted dialer %s", scheme)
		}
	}
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			legacy := newAuthCore(t)
			ln, u := rawListen(t, ml, scheme)
			serverResult := acceptHandler(ml, ln)
			conn, err := rawDial(legacy, u)
			if err != nil {
				// A transport-level refusal is sufficient.
				return
			}
			defer conn.Close()
			clientResult := dialHandler(legacy, conn, pinned(ml.PublicKey()))
			if err := handshakeResult(t, serverResult); err == nil {
				t.Fatal("ML-DSA accepted an old authenticated peer")
			}
			if err := handshakeResult(t, clientResult); err == nil {
				t.Fatal("legacy peer accepted ML-DSA metadata")
			}
		})
	}
}

func TestMLDSAMetadataVersionAndProofContexts(t *testing.T) {
	key, _ := mlDSAIdentity(t)
	core := &Core{identity: key, authHandshake: true}
	base := core.baseMetadata()
	if base.minorVer != mlDSAProtocolVersionMinor || base.minorVer == authProtocolVersionMinor {
		t.Fatal("wrong protocol minor version")
	}
	m := base
	id := key.ID()
	m.publicKey = ed25519.PublicKey(id[:])
	m.nonce = make([]byte, linkNonceSize)
	m.minorVer = authProtocolVersionMinor
	wire, err := m.encodeIdentity(key, nil)
	require_NoError(t, err)
	var decoded version_metadata
	require_NoError(t, decoded.decodeIdentity(bytes.NewReader(wire), nil, key.Suite()))
	if decoded.check(base) {
		t.Fatal("old authenticated metadata version accepted")
	}
	decoded.minorVer = 0xc005
	if decoded.check(base) {
		t.Fatal("block 16 routing version accepted")
	}
	other, _ := mlDSAIdentity(t)
	peer := base
	peerID := other.ID()
	peer.publicKey = ed25519.PublicKey(peerID[:])
	peer.nonce = bytes.Repeat([]byte{2}, linkNonceSize)
	binding := make([]byte, linkBindingSize)
	msg := linkProofMessageContext(mlDSALinkContext, 0, binding, &m, &peer)
	sig, err := key.Sign(mlDSALinkContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !key.Suite().Verify(key.ID(), key.PublicBytes(), mlDSALinkContext, msg, sig) {
		t.Fatal("ML-DSA proof invalid")
	}
	for _, changed := range [][]byte{linkProofMessageContext(mlDSALinkContext, 1, binding, &m, &peer), linkProofMessageContext(mlDSALinkContext, 0, bytes.Repeat([]byte{1}, linkBindingSize), &m, &peer)} {
		if key.Suite().Verify(key.ID(), key.PublicBytes(), mlDSALinkContext, changed, sig) {
			t.Fatal("modified role/channel accepted")
		}
	}
	if key.Suite().Verify(key.ID(), key.PublicBytes(), linkProofContext, msg, sig) {
		t.Fatal("legacy proof context accepted")
	}
}

func TestMLDSALinkPinAndCertificateBinding(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server, client := newMLDSACore(t), newMLDSACore(t)
			ln, u := rawListen(t, server, scheme)
			serverResult := acceptHandler(server, ln)
			conn, err := rawDial(client, u)
			require_NoError(t, err)
			wrong := server.NodeID()
			wrong[0] ^= 1
			// The TLS listener certificate must match its advertised ID.
			meta := &version_metadata{publicKey: ed25519.PublicKey(wrong[:])}
			if _, err := linkBindingForIdentity(conn, mlDSALinkBindingLabel, true, client.identity.Suite(), meta); err == nil {
				t.Fatal("accepted a metadata ID unrelated to the TLS certificate")
			}
			result := dialHandler(client, conn, pinned(ed25519.PublicKey(wrong[:])))
			err = handshakeResult(t, result)
			_ = conn.Close()
			if err == nil || err.Error() != "node public key that does not match pinned keys" {
				t.Fatalf("wrong pin result %v", err)
			}
			_ = handshakeResult(t, serverResult)
		})
	}
}
