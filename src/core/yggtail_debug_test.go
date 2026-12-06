package core

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/Arceliar/phony"
)

// yggtail (audit finding I5): with a key filter (a yggtail instance) the
// debug protocol answers nobody and accepts no answers, so a member cannot
// map the links and tree of other nodes. Without one it works as upstream.
func TestDebugProtocolClosed(t *testing.T) {
	var c Core
	c.proto.init(&c)
	key := keyArray{1}
	answered := false
	c.proto.peersRequests[key] = &reqInfo{callback: func([]byte) { answered = true }, timer: time.NewTimer(time.Hour)}
	c.SetKeyFilter(func(ed25519.PublicKey, bool) bool { return true })
	// Without the gate a request would crash the actor on the empty core;
	// the response below checks the gate on its own.
	c.proto.handleProto(nil, key, []byte{typeProtoDebug, typeDebugGetPeersRequest})
	c.proto.handleProto(nil, key, []byte{typeProtoDebug, typeDebugGetPeersResponse})
	phony.Block(&c.proto, func() {})
	if answered {
		t.Fatal("debug response accepted on a closed network")
	}
	c.keyFilter.Store(nil)
	c.proto.handleProto(nil, key, []byte{typeProtoDebug, typeDebugGetPeersResponse})
	phony.Block(&c.proto, func() {})
	if !answered {
		t.Fatal("upstream debug response not delivered")
	}
}
