package hybrid

import (
	"bytes"
	"encoding/binary"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"testing"
)

func TestTrafficDirection(t *testing.T) {
	key := Direction{Key: [32]byte{1}, IV: [12]byte{2}}
	epoch := EpochID{3}
	src, dst := types.NodeID{4}, types.NodeID{5}
	send, err := NewTrafficDirection(key, epoch, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	recv, err := NewTrafficDirection(key, epoch, src, dst)
	if err != nil {
		t.Fatal(err)
	}
	packets := make([][]byte, 1026)
	for i := range packets {
		packets[i], err = send.Seal([]byte{byte(i)}, 1280)
		if err != nil {
			t.Fatal(err)
		}
	}
	forged := bytes.Clone(packets[0])
	binary.BigEndian.PutUint64(forged[18:], hardPackets-1)
	if _, err := recv.Open(forged, 1280); err == nil {
		t.Fatal("forged high sequence")
	}
	for _, i := range []int{0, 1025, 1024, 2} {
		got, err := recv.Open(packets[i], 1280)
		if err != nil || !bytes.Equal(got, []byte{byte(i)}) {
			t.Fatalf("packet %d: %v", i, err)
		}
	}
	for _, i := range []int{0, 1, 2, 1025} {
		if _, err := recv.Open(packets[i], 1280); err == nil {
			t.Fatalf("accepted stale/replayed packet %d", i)
		}
	}
	empty, err := send.Seal(nil, 1280)
	if err != nil || len(empty) != DataOverhead {
		t.Fatal("keepalive framing")
	}
	if got, err := recv.Open(empty, 1280); err != nil || len(got) != 0 {
		t.Fatal("keepalive authentication")
	}
	send.next = softPackets
	if !send.NeedsRekey() {
		t.Fatal("soft packet limit")
	}
	send.next = hardPackets
	if send.CanSeal(0) {
		t.Fatal("hard packet limit")
	}
	send.next = 0
	send.plaintextBytes = softBytes
	if !send.NeedsRekey() {
		t.Fatal("soft byte limit")
	}
	send.plaintextBytes = hardBytes - 1
	if !send.CanSeal(1) || send.CanSeal(2) {
		t.Fatal("hard byte limit")
	}
	send.Discard()
	if send.CanSeal(0) {
		t.Fatal("discarded direction can seal")
	}
}
