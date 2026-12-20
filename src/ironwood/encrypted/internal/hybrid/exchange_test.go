package hybrid

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func TestExchange(t *testing.T) {
	identity := func(seed byte) *types.Ed25519Identity {
		key, err := types.NewEd25519Identity(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	i, r := identity(1), identity(2)
	h := Header{Initiator: types.NodeID(i.PublicBytes()), Responder: types.NodeID(r.PublicBytes()), Attempt: EpochID{1}}
	now := time.Unix(1000, 0)
	service := NewCookieService()
	cookie := service.Answer(now, h.Responder, h.Initiator, h.Probe(), nil, nil)
	if len(cookie) != probeSize {
		t.Fatal("missing cookie")
	}
	init, e, err := MakeInit(h, i, cookie[headerSize:])
	if err != nil {
		t.Fatal(err)
	}
	if !service.ValidInitCookie(now, init) {
		t.Fatal("invalid cookie")
	}
	for _, index := range []int{35, 83, 99, 135, 200, len(init) - 1} {
		bad := bytes.Clone(init)
		bad[index] ^= 1
		if _, _, err := MakeReply(h, r, bad); err == nil {
			t.Fatalf("modified init at %d", index)
		}
	}
	reply, rs, err := MakeReply(h, r, init)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{1, 35, 83, 99, 200, len(reply) - 1} {
		bad := bytes.Clone(reply)
		bad[index] ^= 1
		if _, err := AcceptReply(h, i.Suite(), init, bad, e); err == nil {
			t.Fatalf("modified reply at %d", index)
		}
	}
	is, err := AcceptReply(h, i.Suite(), init, reply, e)
	if err != nil {
		t.Fatal(err)
	}
	if *is != *rs || is.Initiator.Key == is.Responder.Key || is.Epoch == (EpochID{}) {
		t.Fatal("incorrect directional derivation")
	}
	if !bytes.Equal(is.Confirmation(h, finishType), rs.Confirmation(h, finishType)) ||
		!bytes.Equal(is.Confirmation(h, ackType), rs.Confirmation(h, ackType)) {
		t.Fatal("confirmation mismatch")
	}
	if bytes.Equal(is.Confirmation(h, finishType)[headerSize:], is.Confirmation(h, ackType)[headerSize:]) {
		t.Fatal("confirmation keys not separated")
	}
	if e.x != nil || e.kem != nil {
		t.Fatal("ephemeral references retained")
	}
	if _, err := AcceptReply(h, i.Suite(), init, reply, e); err == nil {
		t.Fatal("accepted reply after disposal")
	}
}

// failingSigner is a key whose signer fails, like an ML-DSA key asked for an oversized context.
type failingSigner struct{ *types.Ed25519Identity }

func (failingSigner) Sign(string, []byte) ([]byte, error) { return nil, errors.New("cannot sign") }

func TestExchangeReportsSignError(t *testing.T) {
	identity := func(seed byte) *types.Ed25519Identity {
		key, err := types.NewEd25519Identity(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	i, r := identity(1), identity(2)
	h := Header{Initiator: types.NodeID(i.PublicBytes()), Responder: types.NodeID(r.PublicBytes()), Attempt: EpochID{1}}
	cookie := NewCookieService().Answer(time.Unix(1000, 0), h.Responder, h.Initiator, h.Probe(), nil, nil)
	if init, _, err := MakeInit(h, failingSigner{i}, cookie[headerSize:]); err == nil || init != nil {
		t.Fatal("init without a signature")
	}
	init, _, err := MakeInit(h, i, cookie[headerSize:])
	if err != nil {
		t.Fatal(err)
	}
	if reply, _, err := MakeReply(h, failingSigner{r}, init); err == nil || reply != nil {
		t.Fatal("reply without a signature")
	}
}
