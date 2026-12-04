package core

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/Arceliar/phony"
	"github.com/yggdrasil-network/yggdrasil-go/src/config"
)

func newSharedQUICNode(t *testing.T) (*Core, *url.URL) {
	t.Helper()
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	c, err := New(cfg.Certificate, nil, SharedQUIC(true))
	require_NoError(t, err)
	t.Cleanup(c.Stop)
	listener, err := c.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	return c, &url.URL{Scheme: "quic", Host: listener.Addr().String()}
}

// Both directions of a shared-socket peering have the same URI.
func TestSharedQUICLinkOwnership(t *testing.T) {
	a, ua := newSharedQUICNode(t)
	b, ub := newSharedQUICNode(t)
	await := func(in, out int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			var incoming, outgoing, total int
			phony.Block(&a.links, func() {
				total = len(a.links._links)
				for info, state := range a.links._links {
					if info.uri == ub.String() && state._conn != nil && bytes.Equal(state._conn.remoteKey, b.PublicKey()) {
						if state.linkType == linkTypeIncoming {
							incoming++
						} else {
							outgoing++
						}
					}
				}
			})
			if total == in+out && incoming == in && outgoing == out {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("want %d inbound, %d outbound; got %d inbound, %d outbound of %d", in, out, incoming, outgoing, total)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	require_NoError(t, b.CallPeer(ua, ""))
	await(1, 0)
	if err := a.RemovePeer(ub, ""); !errors.Is(err, ErrLinkNotConfigured) {
		t.Fatalf("remove inbound-only URI: %v", err)
	}

	// Another connection from B's listener socket has the same source URI.
	// A rejects it while leaving the first incoming handler registered.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dupe, err := b.links.quic.dial(ctx, ua, linkInfo{}, linkOptions{})
	require_NoError(t, err)
	defer dupe.Close()
	require_NoError(t, dupe.SetDeadline(time.Now().Add(3*time.Second)))
	_, err = dupe.Write([]byte{0})
	require_NoError(t, err)
	var one [1]byte
	if _, err = dupe.Read(one[:]); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("duplicate was not promptly closed: %v", err)
	}
	await(1, 0)

	// A failed dial must never clear or replace an accepted connection.
	bad := *ub
	bad.RawQuery = "key=" + hex.EncodeToString(a.PublicKey())
	require_NoError(t, a.AddPeer(&bad, ""))
	deadline := time.Now().Add(5 * time.Second)
	for {
		var failed bool
		phony.Block(&a.links, func() {
			state := a.links._links[linkInfo{uri: ub.String()}]
			failed = state != nil && state._err != nil
		})
		if failed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("dial did not report pinned-key rejection")
		}
		time.Sleep(10 * time.Millisecond)
	}
	require_NoError(t, a.RemovePeer(&bad, ""))
	await(1, 0)
	require_NoError(t, a.AddPeer(ub, ""))
	await(1, 1)
	require_NoError(t, a.RemovePeer(ub, ""))
	await(1, 0)
	require_NoError(t, a.CallPeer(ub, ""))
	await(1, 1)
	// The same remote source may legitimately connect to another local listener.
	other, err := a.Listen(&url.URL{Scheme: "quic", Host: "127.0.0.1:0"}, "")
	require_NoError(t, err)
	require_NoError(t, b.CallPeer(&url.URL{Scheme: "quic", Host: other.Addr().String()}, ""))
	await(2, 1)
	peers := a.GetPeers()
	var incoming int
	for _, peer := range peers {
		if !peer.Up || peer.URI != ub.String() {
			t.Fatalf("invalid shared-socket peer: %+v", peer)
		}
		if peer.Inbound {
			incoming++
		}
	}
	if len(peers) != 3 || incoming != 2 {
		t.Fatalf("expected two inbound and one outbound: %+v", peers)
	}
	a.CloseLinksTo(b.PublicKey())
	await(0, 0)
}

// GetPeers must be safe during the routing handshake, including the first
// latency measurement on a newly authenticated QUIC connection.
func TestGetPeersDuringQUICChurn(t *testing.T) {
	a, ua := newSharedQUICNode(t)
	b, ub := newSharedQUICNode(t)
	ctx, cancel := context.WithCancel(context.Background())
	var polls sync.WaitGroup
	for _, c := range []*Core{a, b} {
		polls.Go(func() {
			for ctx.Err() == nil {
				c.GetPeers()
			}
		})
	}
	t.Cleanup(func() { cancel(); polls.Wait() })
	await := func(connected, aDials bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			left, right := a.GetPeers(), b.GetPeers()
			if !connected && len(left) == 0 && len(right) == 0 {
				return
			}
			if connected && len(left) == 1 && len(right) == 1 {
				l, r := left[0], right[0]
				if l.Up && r.Up && l.Key.Equal(b.PublicKey()) && r.Key.Equal(a.PublicKey()) &&
					l.Inbound != aDials && r.Inbound == aDials && l.Latency > 0 && r.Latency > 0 {
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("connected=%v, aDials=%v: A=%+v B=%+v", connected, aDials, left, right)
			}
			time.Sleep(time.Millisecond)
		}
	}
	for i := range 6 {
		aDials := i%2 == 0
		dialer, target := a, ub
		if !aDials {
			dialer, target = b, ua
		}
		require_NoError(t, dialer.AddPeer(target, ""))
		await(true, aDials)
		require_NoError(t, dialer.RemovePeer(target, ""))
		await(false, aDials)
	}
}
