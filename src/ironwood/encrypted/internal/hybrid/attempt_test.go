package hybrid

import (
	"bytes"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func TestFlightWire(t *testing.T) {
	ids := types.Ed25519Suite{}
	local, peer := types.NodeID{1}, types.NodeID{2}
	for _, mode := range []byte{setup, rekey} {
		var parent *Parent
		var epoch EpochID
		if mode == rekey {
			parent = &Parent{ID: EpochID{3}, Send: [32]byte{4}, Receive: [32]byte{4}}
			epoch = parent.ID
		}
		h := NewHeader(local, peer, epoch)
		for _, kind := range []byte{probe, cookie, initType, replyType, finishType, ackType} {
			size := 32
			switch kind {
			case initType:
				size = initBodySize + ids.SignatureSize()
			case replyType:
				size = replyBodySize + ids.SignatureSize()
			}
			body := append(h.wire(kind), make([]byte, size)...)
			packet, err := MarshalFlight(h, body, parent)
			if err != nil {
				t.Fatal(err)
			}
			sender, receiver := local, peer
			if kind == cookie || kind == replyType || kind == ackType {
				sender, receiver = peer, local
			}
			f, ok := ParseFlight(receiver, sender, ids, packet)
			if !ok || f.Header != h || f.Kind != kind || !bytes.Equal(f.Body, body) || !f.Authenticate(parent) {
				t.Fatalf("parse mode %d kind %d", mode, kind)
			}
			if _, ok := ParseFlight(sender, receiver, ids, packet); ok {
				t.Fatal("accepted swapped roles")
			}
			if _, ok := ParseFlight(receiver, sender, ids, packet[:len(packet)-1]); ok {
				t.Fatal("accepted truncated packet")
			}
			if _, ok := ParseFlight(receiver, sender, ids, append(bytes.Clone(packet), 0)); ok {
				t.Fatal("accepted trailing byte")
			}
			if mode == rekey {
				wrong := *parent
				wrong.ID[0]++
				if f.Authenticate(&wrong) || f.Authenticate(nil) {
					t.Fatal("accepted wrong parent")
				}
				packet[len(packet)-1] ^= 1
				if f.Authenticate(parent) {
					t.Fatal("accepted invalid outer MAC")
				}
			}
		}
	}
}

func TestAttemptRetryAndDuplicates(t *testing.T) {
	now := time.Unix(1000, 0)
	h := NewHeader(types.NodeID{1}, types.NodeID{2}, EpochID{})
	a := NewAttempt(now, h, h.Initiator)
	if !a.Expected(cookie) || a.WaitingForAck() {
		t.Fatal("initial state")
	}
	probeFlight := h.Probe()
	a.RecordFlight(now, nil, probeFlight, cookie)
	if a.Retry(now.Add(249*time.Millisecond)) != nil {
		t.Fatal("early retry")
	}
	for _, elapsed := range []time.Duration{250 * time.Millisecond, 750 * time.Millisecond, 1750 * time.Millisecond, 3750 * time.Millisecond, 5750 * time.Millisecond, 7750 * time.Millisecond} {
		if got := a.Retry(now.Add(elapsed)); !bytes.Equal(got, probeFlight) {
			t.Fatalf("retry at %s", elapsed)
		}
		if a.Retry(now.Add(elapsed)) != nil {
			t.Fatal("retry did not advance")
		}
	}
	if a.Retry(now.Add(8*time.Second)) != nil || !a.Expired(now.Add(8*time.Second)) {
		t.Fatal("deadline")
	}
	a = NewAttempt(now, h, h.Initiator)
	reply := append(h.wire(replyType), make([]byte, replyBodySize)...)
	finish := append(h.wire(finishType), make([]byte, 32)...)
	a.RecordFlight(now, reply, finish, ackType)
	if !a.WaitingForAck() || !a.Expected(ackType) {
		t.Fatal("ack state")
	}
	got := a.Duplicate(now.Add(time.Second), reply)
	if !bytes.Equal(got, finish) {
		t.Fatal("duplicate response")
	}
	got[0] ^= 1
	if !bytes.Equal(a.Duplicate(now.Add(time.Second), reply), finish) {
		t.Fatal("mutable cache")
	}
	if a.Duplicate(now, []byte("another reply")) != nil || a.Duplicate(now.Add(8*time.Second), reply) != nil {
		t.Fatal("accepted modified or expired duplicate")
	}
	a.Discard()
	if a.WaitingForAck() || a.Secrets != nil || a.Ephemeral != nil {
		t.Fatal("discard retained state")
	}
}

func TestAckCache(t *testing.T) {
	now := time.Unix(1000, 0)
	finish, ack := []byte("Finish"), []byte("Ack")
	c := NewAckCache(now, finish, ack)
	if !bytes.Equal(c.Response(now.Add(9999*time.Millisecond), finish), ack) {
		t.Fatal("cache missing")
	}
	if c.Response(now.Add(10*time.Second), finish) != nil || c.Response(now, []byte("Different Finish")) != nil {
		t.Fatal("accepted stale or modified finish")
	}
}

func FuzzParseFlight(f *testing.F) {
	local, peer := types.NodeID{1}, types.NodeID{2}
	suite := types.Ed25519Suite{}
	h := Header{Initiator: peer, Responder: local, Attempt: EpochID{3}}
	f.Add(h.Probe())
	h.Mode = rekey
	h.Parent = EpochID{4}
	parent := &Parent{ID: h.Parent, Send: [32]byte{5}, Receive: [32]byte{5}}
	packet, err := MarshalFlight(h, h.Probe(), parent)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(packet)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, packet []byte) {
		flight, ok := ParseFlight(local, peer, suite, packet)
		if !ok {
			return
		}
		if !flight.Header.valid() || len(flight.Body) < headerSize || !bytes.Equal(flight.Packet, packet) {
			t.Fatal("invalid parsed flight")
		}
		if _, ok := ParseFlight(peer, local, suite, packet); ok {
			t.Fatal("accepted swapped roles")
		}
		_ = flight.Authenticate(parent)
	})
}
