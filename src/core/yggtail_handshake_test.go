package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

var authSchemes = []string{"tls", "quic"}

func newTestCore(t *testing.T, opts ...SetupOption) *Core {
	t.Helper()
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	c, err := New(cfg.Certificate, nil, opts...)
	require_NoError(t, err)
	t.Cleanup(c.Stop)
	return c
}

func newAuthCore(t *testing.T, opts ...SetupOption) *Core {
	return newTestCore(t, append([]SetupOption{AuthenticatedHandshake(true)}, opts...)...)
}

// rawListen opens a transport listener whose connections the test handles itself.
func rawListen(t *testing.T, c *Core, scheme string) (net.Listener, *url.URL) {
	t.Helper()
	proto, err := c.links.dialerFor(&url.URL{Scheme: scheme})
	require_NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ln, err := proto.listen(ctx, &url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	return ln, &url.URL{Scheme: scheme, Host: ln.Addr().String()}
}

func rawDial(c *Core, u *url.URL) (net.Conn, error) {
	proto, err := c.links.dialerFor(u)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return proto.dial(ctx, u, linkInfo{}, linkOptions{})
}

func pinned(key ed25519.PublicKey) linkOptions {
	var k keyArray
	copy(k[:], key)
	return linkOptions{pinnedEd25519Keys: map[keyArray]struct{}{k: {}}}
}

// acceptHandler runs the inbound handshake of c on the next connection of ln.
func acceptHandler(c *Core, ln net.Listener) <-chan error {
	errc := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errc <- err
			return
		}
		defer conn.Close()
		errc <- c.links.handler(linkTypeIncoming, linkOptions{}, &linkConn{Conn: conn}, nil, false)
	}()
	return errc
}

// dialHandler runs the outbound handshake of c on conn.
func dialHandler(c *Core, conn net.Conn, options linkOptions) <-chan error {
	errc := make(chan error, 1)
	go func() { errc <- c.links.handler(linkTypeEphemeral, options, &linkConn{Conn: conn}, nil, false) }()
	return errc
}

// handshakeResult fails instead of hanging when a handshake wrongly succeeds
// and the handler keeps serving the link.
func handshakeResult(t *testing.T, errc <-chan error) error {
	t.Helper()
	select {
	case err := <-errc:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("handshake was accepted")
		return nil
	}
}

// captureHandshake lets member x dial an attacker and records x's metadata block
// and link proof.
func captureHandshake(t *testing.T, x *Core, scheme string) (meta, proof []byte) {
	t.Helper()
	return captureHandshakeWith(t, newAuthCore, x, scheme)
}

// captureHandshakeWith is captureHandshake with an attacker made by mk, of
// the same identity suite as x.
func captureHandshakeWith(t *testing.T, mk func(*testing.T, ...SetupOption) *Core, x *Core, scheme string) (meta, proof []byte) {
	t.Helper()
	m := mk(t)
	ln, u := rawListen(t, m, scheme)
	require_NoError(t, x.CallPeer(u, ""))
	conn, err := ln.Accept()
	require_NoError(t, err)
	defer conn.Close()
	require_NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	var rec bytes.Buffer
	var decoded version_metadata
	require_NoError(t, decoded.decodeIdentity(io.TeeReader(conn, &rec), nil, x.identity.Suite()))
	if !decoded.publicKey.Equal(x.PublicKey()) || len(decoded.nonce) != linkNonceSize {
		t.Fatal("captured metadata is not x's authenticated handshake")
	}
	_, err = conn.Write(identityMetadata(t, m))
	require_NoError(t, err)
	proof = make([]byte, x.identity.Suite().SignatureSize())
	_, err = io.ReadFull(conn, proof)
	require_NoError(t, err)
	return rec.Bytes(), proof
}

// replay sends a captured metadata block and proof in place of the attacker's own.
func replay(conn net.Conn, meta, proof []byte) error {
	if _, err := conn.Write(meta); err != nil {
		return err
	}
	var theirs version_metadata
	if err := theirs.decode(conn, nil); err != nil {
		return err
	}
	_, err := conn.Write(proof)
	return err
}

// yggtail: a handshake recorded from a real member never yields a link (finding H1).
func TestAuthHandshakeRejectsReplay(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			x := newAuthCore(t)
			// Outbound the filter sees the claimed key before any proof;
			// inbound it sees only a proven key, so a replay never reaches it.
			var filtered atomic.Int32
			y := newAuthCore(t, KeyFilter(func(key ed25519.PublicKey, _ bool) bool {
				filtered.Add(1)
				return true
			}))
			meta, proof := captureHandshake(t, x, scheme)
			m := newAuthCore(t)

			t.Run("inbound", func(t *testing.T) {
				ln, u := rawListen(t, y, scheme)
				errc := acceptHandler(y, ln)
				conn, err := rawDial(m, u)
				require_NoError(t, err)
				defer conn.Close()
				require_NoError(t, replay(conn, meta, proof))
				if err := handshakeResult(t, errc); !errors.Is(err, ErrHandshakeInvalidProof) {
					t.Fatalf("replayed inbound handshake: %v", err)
				}
			})

			t.Run("outbound", func(t *testing.T) {
				ln, u := rawListen(t, m, scheme)
				done := make(chan struct{})
				defer close(done)
				go func() {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					defer conn.Close()
					_ = replay(conn, meta, proof)
					<-done
				}()
				conn, err := rawDial(y, u)
				require_NoError(t, err)
				defer conn.Close()
				err = handshakeResult(t, dialHandler(y, conn, pinned(x.PublicKey())))
				if !errors.Is(err, ErrHandshakeInvalidProof) {
					t.Fatalf("replayed outbound handshake with pinned key: %v", err)
				}
			})
			if n := filtered.Load(); n != 1 {
				t.Fatalf("KeyFilter calls for two replayed handshakes: %d, want the outbound claim only", n)
			}
		})
	}
}

// yggtail: a relay terminating TLS separately towards each member cannot forward
// their proofs, because each proof is bound to its own TLS session.
func TestAuthHandshakeRejectsTLSRelay(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			x, y, r := newAuthCore(t), newAuthCore(t), newAuthCore(t)
			yl, yu := rawListen(t, y, scheme)
			rl, ru := rawListen(t, r, scheme)
			yerr := acceptHandler(y, yl)
			go func() {
				c1, err := rl.Accept()
				if err != nil {
					return
				}
				defer c1.Close()
				c2, err := rawDial(r, yu)
				if err != nil {
					return
				}
				defer c2.Close()
				go func() { _, _ = io.Copy(c2, c1) }()
				_, _ = io.Copy(c1, c2)
			}()
			conn, err := rawDial(x, ru)
			require_NoError(t, err)
			defer conn.Close()
			// The listener refuses the dialer's proof and never sends its own.
			if err := handshakeResult(t, dialHandler(x, conn, pinned(y.PublicKey()))); err == nil || !strings.Contains(err.Error(), "read handshake proof") {
				t.Fatalf("dialer through relay: %v, want a failed read of the listener's proof", err)
			}
			if err := handshakeResult(t, yerr); !errors.Is(err, ErrHandshakeInvalidProof) {
				t.Fatalf("listener through relay: %v", err)
			}
		})
	}
}

// yggtail: authenticated members link over both transports.
func TestAuthHandshakeLinks(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			a, b := newAuthCore(t), newAuthCore(t)
			l, err := a.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
			require_NoError(t, err)
			u := &url.URL{Scheme: scheme, Host: l.Addr().String(), RawQuery: "key=" + hex.EncodeToString(a.PublicKey())}
			require_NoError(t, b.CallPeer(u, ""))
			deadline := time.Now().Add(5 * time.Second)
			for authenticatedLinks(a, b.PublicKey(), true) != 1 || authenticatedLinks(b, a.PublicKey(), false) != 1 {
				if time.Now().After(deadline) {
					t.Fatal("no authenticated link")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// authenticatedLinks counts c's inbound or outbound links that passed the handshake with key.
func authenticatedLinks(c *Core, key ed25519.PublicKey, incoming bool) (n int) {
	phony.Block(&c.links, func() {
		for _, state := range c.links._links {
			if (state.linkType == linkTypeIncoming) == incoming && state._conn != nil && bytes.Equal(state._conn.remoteKey, key) {
				n++
			}
		}
	})
	return
}

// yggtail: nodes with and without the authenticated handshake never link.
func TestAuthHandshakeVersionMismatch(t *testing.T) {
	a, b := newAuthCore(t), newTestCore(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require_NoError(t, err)
	defer ln.Close()
	ca, err := net.Dial("tcp", ln.Addr().String())
	require_NoError(t, err)
	defer ca.Close()
	cb, err := ln.Accept()
	require_NoError(t, err)
	defer cb.Close()
	errc := make(chan error, 1)
	go func() { errc <- b.links.handler(linkTypeIncoming, linkOptions{}, &linkConn{Conn: cb}, nil, false) }()
	errA := a.links.handler(linkTypeEphemeral, linkOptions{}, &linkConn{Conn: ca}, nil, false)
	for _, err := range []error{errA, <-errc} {
		if err == nil || !strings.Contains(err.Error(), "incompatible version") {
			t.Fatalf("mixed handshake: %v", err)
		}
	}
}

// yggtail: an inbound link beyond MaxInboundPerKey is closed after the handshake.
func TestMaxInboundPerKey(t *testing.T) {
	x, y := newAuthCore(t), newAuthCore(t, MaxInboundPerKey(4))
	l, err := y.Listen(&url.URL{Scheme: "tls", Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	u := &url.URL{Scheme: "tls", Host: l.Addr().String()}
	inbound := func() int { return authenticatedLinks(y, x.PublicKey(), true) }
	results := make(chan error, 5)
	dial := func() {
		conn, err := rawDial(x, u)
		require_NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		go func() {
			results <- x.links.handler(linkTypeEphemeral, linkOptions{}, &linkConn{Conn: conn}, nil, false)
		}()
	}
	for range 4 {
		dial()
	}
	deadline := time.Now().Add(5 * time.Second)
	for inbound() != 4 {
		if time.Now().After(deadline) {
			t.Fatalf("want 4 inbound links, got %d", inbound())
		}
		time.Sleep(10 * time.Millisecond)
	}
	dial()
	select {
	case err := <-results:
		if err == nil {
			t.Fatal("fifth inbound link was closed without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("fifth inbound link was not closed")
	}
	select {
	case err := <-results:
		t.Fatalf("a link within the limit was closed: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if n := inbound(); n != 4 {
		t.Fatalf("want 4 inbound links, got %d", n)
	}
}

// yggtail: the nonce field round-trips and has a fixed length.
func TestVersionNonce(t *testing.T) {
	pk, sk, err := ed25519.GenerateKey(nil)
	require_NoError(t, err)
	m := version_metadata{majorVer: 0, minorVer: authProtocolVersionMinor, publicKey: pk, nonce: bytes.Repeat([]byte{7}, linkNonceSize)}
	wire, err := m.encode(sk, nil)
	require_NoError(t, err)
	var got version_metadata
	require_NoError(t, got.decode(bytes.NewReader(wire), nil))
	if !bytes.Equal(got.nonce, m.nonce) || got.minorVer != authProtocolVersionMinor {
		t.Fatalf("round-trip: %+v", got)
	}
	m.nonce = m.nonce[:16]
	wire, err = m.encode(sk, nil)
	require_NoError(t, err)
	if err := got.decode(bytes.NewReader(wire), nil); err != ErrHandshakeInvalidLength {
		t.Fatalf("short nonce: %v", err)
	}
}

// yggtail: an authenticated node rejects a peer that sends no nonce.
func TestAuthHandshakeRequiresNonce(t *testing.T) {
	a := newAuthCore(t)
	remote, secret, err := ed25519.GenerateKey(nil)
	require_NoError(t, err)
	ca, cb := net.Pipe()
	defer ca.Close()
	defer cb.Close()
	go func() {
		var m version_metadata
		if m.decode(cb, nil) != nil {
			return
		}
		m = a.baseMetadata()
		m.publicKey = remote
		if wire, err := m.encode(secret, nil); err == nil {
			_, _ = cb.Write(wire)
		}
	}()
	err = a.links.handler(linkTypeIncoming, linkOptions{}, &linkConn{Conn: ca}, nil, false)
	if !errors.Is(err, ErrHandshakeMissingNonce) {
		t.Fatalf("handshake without nonce: %v", err)
	}
}

// noProof completes the metadata exchange with meta and reports an error
// unless the other side then closes without sending a proof.
func noProof(conn net.Conn, meta []byte) error {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := conn.Write(meta); err != nil {
		return err
	}
	// Closing a QUIC connection may discard the metadata still in flight;
	// a close before or after it is the same verdict.
	var theirs version_metadata
	if err := theirs.decode(conn, nil); err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return err
		}
		return nil
	}
	n, err := io.Copy(io.Discard, conn)
	var timeout net.Error
	if n != 0 || (errors.As(err, &timeout) && timeout.Timeout()) {
		return fmt.Errorf("peer sent %d bytes after metadata (%v), want a close without proof", n, err)
	}
	return nil
}

// yggtail: a key refused by KeyFilter gets no proof signature (audit finding S-12);
// inbound the filter sees only a key the dialer proved.
func TestAuthHandshakeFiltersClaimedKey(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			m := newAuthCore(t)
			var inboundSeen, outboundSeen atomic.Int32
			y := newAuthCore(t, KeyFilter(func(key ed25519.PublicKey, inbound bool) bool {
				if inbound {
					inboundSeen.Add(1)
				} else {
					outboundSeen.Add(1)
				}
				return !key.Equal(m.PublicKey())
			}))

			t.Run("inbound", func(t *testing.T) {
				// The dialer proves its key; the listener refuses it without
				// a proof of its own.
				ln, u := rawListen(t, y, scheme)
				errc := acceptHandler(y, ln)
				conn, err := rawDial(m, u)
				require_NoError(t, err)
				defer conn.Close()
				if err := handshakeResult(t, dialHandler(m, conn, linkOptions{})); err == nil {
					t.Fatal("the refused dialer linked")
				}
				if err := handshakeResult(t, errc); err == nil || err.Error() != "key not allowed" {
					t.Fatalf("inbound handshake of a refused key: %v", err)
				}
			})

			t.Run("outbound", func(t *testing.T) {
				ln, u := rawListen(t, m, scheme)
				meta := testMetadata(t, m)
				result := make(chan error, 1)
				go func() {
					conn, err := ln.Accept()
					if err == nil {
						defer conn.Close()
						err = noProof(conn, meta)
					}
					result <- err
				}()
				conn, err := rawDial(y, u)
				require_NoError(t, err)
				defer conn.Close()
				err = handshakeResult(t, dialHandler(y, conn, linkOptions{}))
				if err == nil || err.Error() != "key not allowed" {
					t.Fatalf("outbound handshake to a refused key: %v", err)
				}
				_ = conn.Close() // the link worker closes a failed connection
				require_NoError(t, <-result)
			})
			if inboundSeen.Load() != 1 || outboundSeen.Load() != 1 {
				t.Fatalf("filter calls inbound %d outbound %d, want one claim each", inboundSeen.Load(), outboundSeen.Load())
			}
		})
	}
}

// identityMetadata is c's metadata block with a fresh nonce, for any suite.
func identityMetadata(t *testing.T, c *Core) []byte {
	t.Helper()
	own := c.baseMetadata()
	own.publicKey = c.PublicKey()
	own.nonce = make([]byte, linkNonceSize)
	_, _ = rand.Read(own.nonce)
	wire, err := own.encodeIdentity(c.identity, nil)
	require_NoError(t, err)
	return wire
}

// identitySuites are the core constructors the handshake tests run with.
var identitySuites = map[string]func(*testing.T, ...SetupOption) *Core{"ed25519": newAuthCore, "mldsa": newMLDSACore}

// afterClaim sends meta and a proof that does not verify, and returns the
// number of bytes the listener sent after its metadata before it closed.
func afterClaim(conn net.Conn, meta []byte, proofSize int, suite types.IdentitySuite) (int64, error) {
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return 0, err
	}
	if _, err := conn.Write(meta); err != nil {
		return 0, err
	}
	var theirs version_metadata
	if err := theirs.decodeIdentity(conn, nil, suite); err != nil {
		return 0, err
	}
	if _, err := conn.Write(make([]byte, proofSize)); err != nil {
		return 0, err
	}
	n, err := io.Copy(io.Discard, conn)
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return n, err
	}
	return n, nil
}

// yggtail: a stranger cannot tell a member's key from an unknown one. It
// replays a member's captured metadata or sends its own; either claim ends
// with the same error, no bytes from the listener and no filter call, and
// the listener signs nothing for an unproven key (IDEA-06).
func TestAuthHandshakeHidesMembership(t *testing.T) {
	for suiteName, mk := range identitySuites {
		for _, scheme := range authSchemes {
			t.Run(suiteName+"/"+scheme, func(t *testing.T) {
				hidesMembership(t, mk, scheme)
			})
		}
	}
}

func hidesMembership(t *testing.T, mk func(*testing.T, ...SetupOption) *Core, scheme string) {
	member, stranger := mk(t), mk(t)
	var filtered atomic.Int32
	y := mk(t, KeyFilter(func(key ed25519.PublicKey, inbound bool) bool {
		filtered.Add(1)
		return key.Equal(member.PublicKey())
	}))
	memberMeta, _ := captureHandshakeWith(t, mk, member, scheme)
	suite := y.identity.Suite()
	for name, meta := range map[string][]byte{"member": memberMeta, "unknown": identityMetadata(t, stranger)} {
		ln, u := rawListen(t, y, scheme)
		errc := acceptHandler(y, ln)
		conn, err := rawDial(stranger, u)
		require_NoError(t, err)
		n, err := afterClaim(conn, meta, suite.SignatureSize(), suite)
		_ = conn.Close()
		if err != nil || n != 0 {
			t.Fatalf("%s claim: the listener sent %d bytes after its metadata (%v)", name, n, err)
		}
		if err := handshakeResult(t, errc); !errors.Is(err, ErrHandshakeInvalidProof) {
			t.Fatalf("%s claim ended with %v", name, err)
		}
	}
	if filtered.Load() != 0 {
		t.Fatalf("the filter saw %d unproven claims", filtered.Load())
	}
}

// yggtail: with inline identities the dialer's filter sees the listener's key
// only after its TLS certificate proved it: a listener that replays a
// member's metadata behind its own certificate never reaches the filter.
func TestAuthHandshakeDialerFiltersProvenKey(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			member, impostor := newMLDSACore(t), newMLDSACore(t)
			var filtered atomic.Int32
			y := newMLDSACore(t, KeyFilter(func(ed25519.PublicKey, bool) bool {
				filtered.Add(1)
				return true
			}))
			memberMeta, _ := captureHandshakeWith(t, newMLDSACore, member, scheme)
			ln, u := rawListen(t, impostor, scheme)
			done := make(chan struct{})
			defer close(done)
			go func() {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.Write(memberMeta)
				<-done
			}()
			conn, err := rawDial(y, u)
			require_NoError(t, err)
			defer conn.Close()
			err = handshakeResult(t, dialHandler(y, conn, linkOptions{}))
			if err == nil || !strings.Contains(err.Error(), "certificate public key differs") {
				t.Fatalf("dial to a listener claiming another key: %v", err)
			}
			if filtered.Load() != 0 {
				t.Fatal("the dialer's filter saw a key the listener's certificate did not prove")
			}
		})
	}
}

// yggtail: a claim of our own key never stops an outbound redial before the
// proof, and an inbound one is refused before signing.
func TestAuthHandshakeClaimedSelf(t *testing.T) {
	y := newAuthCore(t)
	ok := version_metadata{publicKey: y.PublicKey()}
	if err := y.links.checkClaimedKey(ok.publicKey, false); err != nil {
		t.Fatalf("outbound self claim decided before proof: %v", err)
	}
	if err := y.links.checkClaimedKey(ok.publicKey, true); !errors.Is(err, ErrLinkToSelf) {
		t.Fatalf("inbound self claim: %v", err)
	}
}
