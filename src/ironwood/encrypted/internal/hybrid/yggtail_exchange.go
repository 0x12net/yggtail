package hybrid

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"errors"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	initType      = 3
	replyType     = 4
	finishType    = 5
	ackType       = 6
	initBodySize  = 1248
	replyBodySize = 1120
)

var errExchange = errors.New("invalid hybrid session exchange")

// Header identifies an exchange. Its encoding is independent of the identity suite.
type Header struct {
	Mode                 byte
	Initiator, Responder types.NodeID
	Parent, Attempt      EpochID
}

func (h Header) wire(kind byte) []byte {
	out := make([]byte, headerSize)
	out[0], out[1], out[2] = version, kind, h.Mode
	copy(out[3:35], h.Initiator[:])
	copy(out[35:67], h.Responder[:])
	copy(out[67:83], h.Parent[:])
	copy(out[83:99], h.Attempt[:])
	return out
}

func (h Header) valid() bool {
	return h.Initiator != h.Responder && (h.Mode == setup && h.Parent == (EpochID{}) || h.Mode == rekey && h.Parent != (EpochID{}))
}

func (h Header) matches(packet []byte, kind byte, size int) bool {
	return h.valid() && len(packet) == size && bytes.Equal(packet[:headerSize], h.wire(kind))
}

func (h Header) Probe() []byte {
	return append(h.wire(probe), make([]byte, 32)...)
}

type Ephemeral struct {
	x   *ecdh.PrivateKey
	kem *mlkem.DecapsulationKey768
}

func (e *Ephemeral) Discard() { e.x = nil; e.kem = nil }

type Direction struct {
	Key            [32]byte
	IV             [12]byte
	Confirm, Rekey [32]byte
}

type Secrets struct {
	Initiator, Responder Direction
	Epoch                EpochID
	Transcript           [32]byte
}

func signatureInput(h Header, kind, role byte, transcript [32]byte) []byte {
	out := append([]byte("yt-sig-v1"), version, kind, role)
	out = append(out, h.Initiator[:]...)
	out = append(out, h.Responder[:]...)
	return append(out, transcript[:]...)
}

func identityMatches(key types.NodeIdentity, id types.NodeID) bool {
	got, valid := key.Suite().ID(key.PublicBytes())
	return valid && got == id
}

func appendProof(out []byte, key types.NodeIdentity, h Header, kind, role byte, context string, prior []byte) ([]byte, error) {
	if key.Suite().InlineKeySize() != 0 {
		out = append(out, key.PublicBytes()...)
	}
	hash := sha256.New()
	hash.Write(prior)
	hash.Write(out)
	sig, err := key.Sign(context, signatureInput(h, kind, role, [32]byte(hash.Sum(nil))))
	if err != nil {
		return nil, err
	}
	return append(out, sig...), nil
}

func verifyProof(packet, prior []byte, suite types.IdentitySuite, h Header, id types.NodeID, kind, role byte, context string) bool {
	end := len(packet) - suite.SignatureSize()
	pub := id[:]
	if n := suite.InlineKeySize(); n != 0 {
		pub = packet[end-n : end]
	}
	hash := sha256.New()
	hash.Write(prior)
	hash.Write(packet[:end])
	return suite.Verify(id, pub, context, signatureInput(h, kind, role, [32]byte(hash.Sum(nil))), packet[end:])
}

// MakeInit consumes an accepted Cookie body. The session manager verifies the
// Cookie header and outer tag and reserves work before calling this function.
func MakeInit(h Header, key types.NodeIdentity, cookieBody []byte) ([]byte, *Ephemeral, error) {
	if !h.valid() || len(cookieBody) != 32 || !identityMatches(key, h.Initiator) {
		return nil, nil, errExchange
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	out := append(h.wire(initType), cookieBody...)
	out = append(out, x.PublicKey().Bytes()...)
	out = append(out, kem.EncapsulationKey().Bytes()...)
	out, err = appendProof(out, key, h, initType, 0, "yggtail-session-init-v1", nil)
	if err != nil {
		return nil, nil, err
	}
	return out, &Ephemeral{x: x, kem: kem}, nil
}

// VerifyInit checks the authenticated transcript before allocating candidate
// state or generating responder keys.
func VerifyInit(h Header, suite types.IdentitySuite, init []byte) bool {
	return h.matches(init, initType, headerSize+initBodySize+suite.InlineKeySize()+suite.SignatureSize()) &&
		verifyProof(init, nil, suite, h, h.Initiator, initType, 0, "yggtail-session-init-v1")
}

// MakeReply requires a checked cookie, admission, and reserved work.
func MakeReply(h Header, key types.NodeIdentity, init []byte) ([]byte, *Secrets, error) {
	if !VerifyInit(h, key.Suite(), init) {
		return nil, nil, errExchange
	}
	return makeVerifiedReply(h, key, init)
}

func makeVerifiedReply(h Header, key types.NodeIdentity, init []byte) ([]byte, *Secrets, error) {
	if !identityMatches(key, h.Responder) {
		return nil, nil, errExchange
	}
	xpub, err := ecdh.X25519().NewPublicKey(init[131:163])
	if err != nil {
		return nil, nil, err
	}
	kem, err := mlkem.NewEncapsulationKey768(init[163:1347])
	if err != nil {
		return nil, nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	xsecret, err := x.ECDH(xpub)
	if err != nil {
		return nil, nil, err
	}
	defer clear(xsecret)
	ksecret, ct := kem.Encapsulate()
	defer clear(ksecret)
	reply := append(h.wire(replyType), x.PublicKey().Bytes()...)
	reply = append(reply, ct...)
	reply, err = appendProof(reply, key, h, replyType, 1, "yggtail-session-reply-v1", init)
	if err != nil {
		return nil, nil, err
	}
	secrets, err := derive(init, reply, xsecret, ksecret)
	return reply, secrets, err
}

func AcceptReply(h Header, suite types.IdentitySuite, init, reply []byte, e *Ephemeral) (*Secrets, error) {
	if e == nil || e.x == nil || e.kem == nil ||
		!h.matches(reply, replyType, headerSize+replyBodySize+suite.InlineKeySize()+suite.SignatureSize()) ||
		!verifyProof(reply, init, suite, h, h.Responder, replyType, 1, "yggtail-session-reply-v1") {
		return nil, errExchange
	}
	xpub, err := ecdh.X25519().NewPublicKey(reply[99:131])
	if err != nil {
		return nil, err
	}
	xsecret, err := e.x.ECDH(xpub)
	if err != nil {
		return nil, err
	}
	defer clear(xsecret)
	ksecret, err := e.kem.Decapsulate(reply[131:1219])
	if err != nil {
		return nil, err
	}
	defer clear(ksecret)
	e.Discard()
	return derive(init, reply, xsecret, ksecret)
}

func derive(init, reply, xsecret, ksecret []byte) (*Secrets, error) {
	hash := sha256.New()
	hash.Write(init)
	hash.Write(reply)
	s := &Secrets{Transcript: [32]byte(hash.Sum(nil))}
	ikm := make([]byte, len(xsecret)+len(ksecret))
	copy(ikm, xsecret)
	copy(ikm[len(xsecret):], ksecret)
	defer clear(ikm)
	prk, err := hkdf.Extract(sha256.New, ikm, s.Transcript[:])
	if err != nil {
		return nil, err
	}
	defer clear(prk)
	for _, item := range []struct {
		label string
		dest  []byte
	}{
		{"i-key", s.Initiator.Key[:]}, {"r-key", s.Responder.Key[:]},
		{"i-iv", s.Initiator.IV[:]}, {"r-iv", s.Responder.IV[:]},
		{"i-confirm", s.Initiator.Confirm[:]}, {"r-confirm", s.Responder.Confirm[:]},
		{"i-rekey", s.Initiator.Rekey[:]}, {"r-rekey", s.Responder.Rekey[:]},
		{"epoch", s.Epoch[:]},
	} {
		buf, err := hkdf.Expand(sha256.New, prk, "yt-session-v1/"+item.label+string(s.Transcript[:]), len(item.dest))
		if err != nil {
			return nil, err
		}
		copy(item.dest, buf)
		clear(buf)
	}
	if s.Epoch == (EpochID{}) {
		return nil, errExchange
	}
	return s, nil
}

func (s *Secrets) Confirmation(h Header, kind byte) []byte {
	var key [32]byte
	switch kind {
	case finishType:
		key = s.Initiator.Confirm
	case ackType:
		key = s.Responder.Confirm
	default:
		return nil
	}
	defer clear(key[:])
	header := h.wire(kind)
	mac := hmac.New(sha256.New, key[:])
	mac.Write(header)
	mac.Write(s.Transcript[:])
	return append(header, mac.Sum(nil)...)
}
