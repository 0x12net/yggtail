package admin

import (
	"errors"
	"testing"
)

// yggtail: with an instance policy, addPeer never binds a dial to an
// interface (PLAN.md task 7.2). The socket has no core: reaching AddPeer would
// panic, so an error here also proves nothing was dialed.
func TestAddPeerRejectsInterface(t *testing.T) {
	a := &AdminSocket{}
	checked := 0
	a.config.validatePeer = func(string) error { checked++; return nil }
	err := a.addPeerHandler(&AddPeerRequest{Uri: "tls://[fe80::1]:12345", Sintf: "eth0"}, &AddPeerResponse{})
	if err == nil {
		t.Fatal("addPeer with an interface accepted")
	}
	if checked != 0 {
		t.Fatal("URI checked before the interface was refused")
	}
	denied := errors.New("denied")
	a.config.validatePeer = func(string) error { return denied }
	if err = a.addPeerHandler(&AddPeerRequest{Uri: "tls://203.0.113.1:1"}, &AddPeerResponse{}); !errors.Is(err, denied) {
		t.Fatalf("URI policy not applied without an interface: %v", err)
	}
}
