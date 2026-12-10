package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/Arceliar/phony"
)

// pushServer listens on scheme with the push option and a handler that
// records the envelope and answers verdict.
func pushServer(t *testing.T, scheme string, verdict byte, opts ...SetupOption) (*Core, *url.URL, chan []byte) {
	t.Helper()
	c := newTestCore(t, opts...)
	got := make(chan []byte, 4)
	c.SetManifestPushHandler(func(conn net.Conn, _ net.Addr) {
		var state tls.ConnectionState
		switch tc := conn.(type) {
		case *tls.Conn:
			state = tc.ConnectionState()
		case *linkQUICStream:
			state = tc.ConnectionState().TLS
		}
		if state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 {
			t.Errorf("push negotiated TLS %x, group %v", state.Version, state.CurveID)
		}
		// The push is never registered as a link or a peer.
		var links int
		phony.Block(&c.links, func() { links = len(c.links._links) })
		if links != 0 || len(c.GetPeers()) != 0 {
			t.Error("push connection reached the link handler")
		}
		envelope, ok, err := ReadManifestPush(conn)
		if err != nil || !ok {
			t.Error("reading push:", err, ok)
			return
		}
		got <- envelope
		_, _ = conn.Write([]byte{verdict})
	})
	l, err := c.Listen(&url.URL{Scheme: scheme, Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	return c, &url.URL{Scheme: scheme, Host: l.Addr().String()}, got
}

func TestManifestPush(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server, u, got := pushServer(t, scheme, 1, ManifestPush(true), AuthenticatedHandshake(true), SharedQUIC(true))
			client := newTestCore(t, AuthenticatedHandshake(true), SharedQUIC(true))
			envelope := bytes.Repeat([]byte("x"), MaxPushedEnvelope)
			verdict, err := client.PushManifest(context.Background(), u, server.PublicKey(), envelope)
			if err != nil || verdict != 1 {
				t.Fatal(verdict, err)
			}
			if !bytes.Equal(<-got, envelope) {
				t.Fatal("envelope differs")
			}
			// A node-less admin client gets the same exchange.
			if verdict, err := DialManifestPush(context.Background(), u, server.PublicKey(), []byte("{}")); err != nil || verdict != 1 {
				t.Fatal("admin push:", verdict, err)
			}
			<-got
			// Links without ALPN are unaffected by the push protocol on the same listener.
			pinned := *u
			pinned.RawQuery = "key=" + hex.EncodeToString(server.PublicKey())
			require_NoError(t, client.CallPeer(&pinned, ""))
			deadline := time.Now().Add(5 * time.Second)
			for authenticatedLinks(server, client.PublicKey(), true) != 1 {
				if time.Now().After(deadline) {
					t.Fatal("link did not establish next to the push protocol")
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

// A client expecting another key, or a server without the push protocol,
// aborts in the handshake: the server never sees a byte of the envelope.
func TestManifestPushVerifiesServer(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			_, u, got := pushServer(t, scheme, 0, ManifestPush(true))
			client := newTestCore(t)
			other, _, _ := ed25519.GenerateKey(nil)
			if _, err := client.PushManifest(context.Background(), u, other, []byte("{}")); err == nil {
				t.Fatal("push to a server proving another key")
			}
			if _, err := DialManifestPush(context.Background(), u, other, []byte("{}")); err == nil {
				t.Fatal("admin push to a server proving another key")
			}
			plain, plainURL, _ := pushServer(t, scheme, 0)
			if _, err := client.PushManifest(context.Background(), plainURL, plain.PublicKey(), []byte("{}")); err == nil {
				t.Fatal("push to a server without the push protocol")
			}
			select {
			case <-got:
				t.Fatal("server received an envelope")
			case <-time.After(200 * time.Millisecond):
			}
		})
	}
}

// Without a handler, push connections are closed without a verdict.
func TestManifestPushWithoutHandler(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server, u, _ := pushServer(t, scheme, 0, ManifestPush(true))
			server.SetManifestPushHandler(nil)
			if _, err := newTestCore(t).PushManifest(context.Background(), u, server.PublicKey(), []byte("{}")); err == nil {
				t.Fatal("verdict without a handler")
			}
		})
	}
}

func TestHybridLinkGroup(t *testing.T) {
	for _, scheme := range authSchemes {
		for _, classical := range []string{"neither", "client", "server"} {
			t.Run(scheme+"/"+classical, func(t *testing.T) {
				client, server := newAuthCore(t), newAuthCore(t)
				var proto linkProtocol = client.links.tls
				cc, sc := client.links.tls.config, server.links.tls.config
				if scheme == "quic" {
					proto = client.links.quic
					cc, sc = client.links.quic.tlsconfig, server.links.quic.tlsconfig
				}
				if classical == "client" {
					cc.CurvePreferences = []tls.CurveID{tls.X25519}
				}
				if classical == "server" {
					sc.CurvePreferences = []tls.CurveID{tls.X25519}
				}
				u := &url.URL{Scheme: scheme, Host: "127.0.0.1:0"}
				listener, err := server.Listen(u, "")
				require_NoError(t, err)
				u.Host = listener.Addr().String()
				conn, err := proto.dial(t.Context(), u, linkInfo{}, linkOptions{})
				if err != nil {
					if classical == "neither" {
						t.Fatal(err)
					}
					return
				}
				defer conn.Close()
				if classical != "neither" {
					t.Fatal("classical-only handshake succeeded")
				}
				var state tls.ConnectionState
				switch tc := conn.(type) {
				case *tls.Conn:
					state = tc.ConnectionState()
				case *linkQUICStream:
					state = tc.ConnectionState().TLS
				}
				if state.CurveID != tls.X25519MLKEM768 || state.Version != tls.VersionTLS13 {
					t.Fatalf("link negotiated TLS %x, group %v", state.Version, state.CurveID)
				}
			})
		}
	}
}

func TestPushClientsRequireHybridServer(t *testing.T) {
	for _, scheme := range authSchemes {
		t.Run(scheme, func(t *testing.T) {
			server := newTestCore(t, ManifestPush(true))
			// The ALPN callback clones the base config after receiving ClientHello.
			server.config.tls.CurvePreferences = []tls.CurveID{tls.X25519}
			server.links.tls.config.CurvePreferences = []tls.CurveID{tls.X25519}
			server.links.quic.tlsconfig.CurvePreferences = []tls.CurveID{tls.X25519}
			server.SetManifestPushHandler(func(net.Conn, net.Addr) {
				t.Error("classical-only server received push")
			})
			u := &url.URL{Scheme: scheme, Host: "127.0.0.1:0"}
			listener, err := server.Listen(u, "")
			require_NoError(t, err)
			u.Host = listener.Addr().String()
			client := newTestCore(t)
			for _, push := range []func(context.Context, *url.URL, ed25519.PublicKey, []byte) (byte, error){client.PushManifest, DialManifestPush} {
				if _, err := push(t.Context(), u, server.PublicKey(), []byte("test")); err == nil {
					t.Fatal("push succeeded with a classical-only server")
				}
			}
		})
	}
}
