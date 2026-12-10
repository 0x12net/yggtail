package network

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestUpstreamSignedWire(t *testing.T) {
	var c crypto
	if err := c.initIdentity(ed25519.NewKeyFromSeed(make([]byte, 32)), nil); err != nil {
		t.Fatal(err)
	}
	res := routerSigRes{routerSigReq: routerSigReq{seq: 7, nonce: 11}, port: 3}
	msg := res.bytesForSig(c.publicKey, c.publicKey)
	res.psig = c.sign(parentContext, msg)
	ann := routerAnnounce{key: c.publicKey, parent: c.publicKey, routerSigRes: res, sig: res.psig}
	notify := pathNotify{source: c.publicKey, dest: c.publicKey, info: pathNotifyInfo{seq: 7, path: []peerPort{3, 4}}}
	notify.info.sign(&c)
	for _, tc := range []struct {
		name   string
		encode func([]byte) ([]byte, error)
		want   string
	}{
		{"response", res.encode, "6218abc5210f49ba3e948767fcd410e1af5a0a93cdd6b878761622eb9b07ffef"},
		{"announcement", ann.encode, "339ac49431e2e0d51abce5602577faf7d487af480691731a48d1ce846c6610b8"},
		{"path", notify.encode, "c0b766e871d9c8b99beac2ed0d120a42aee244d4429715ec05dec2585dfbc0b3"},
	} {
		data, err := tc.encode(nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != tc.want {
			t.Errorf("%s wire digest %s", tc.name, got)
		}
	}
}
