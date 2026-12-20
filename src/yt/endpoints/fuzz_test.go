package endpoints

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

func fuzzKey(f *testing.F) *keys.MLDSA65Identity {
	k, err := keys.NewMLDSA65Identity(bytes.Repeat([]byte{7}, keys.MLDSA65SeedSize))
	if err != nil {
		f.Fatal(err)
	}
	return k
}

func fuzzPayloads(f *testing.F, key string) [][]byte {
	r := Record{V: Version, ID: "a1b2c3", Key: key, Seq: 6000000000001, NAT: "cone", Punch: true,
		Endpoints: []string{"quic://192.168.0.2:10", "tls://[2001:db8::1]:443", "quic://vpn.example.org:23235"}}
	b, err := json.Marshal(r)
	if err != nil {
		f.Fatal(err)
	}
	r.Endpoints = []string{}
	empty, _ := json.Marshal(r)
	return [][]byte{b, empty,
		bytes.Replace(b, []byte(`"nat":"cone"`), []byte(`"nat":"cone","nat":"other"`), 1),
		bytes.Replace(b, []byte(`"seq":6000000000001`), []byte(`"seq":0`), 1),
		bytes.Replace(b, []byte(`"quic://192.168.0.2:10"`), []byte(`"quic://127.0.0.1:1","quic://h:1?key=00","ws://h:1"`), 1),
		bytes.Replace(b, []byte(`"v":2`), []byte(`"V":2`), 1)}
}

func checkRecord(t *testing.T, raw []byte, r Record, key string) {
	if len(raw) > MaxRecord || r.V != Version || r.ID != "a1b2c3" || r.Key != key || r.Seq == 0 || r.Endpoints == nil || len(r.Endpoints) > wirelimits.MaxEndpoints {
		t.Fatalf("accepted record %+v", r)
	}
	if !slices.Contains([]string{"none", "cone", "symmetric", "unknown"}, r.NAT) {
		t.Fatalf("accepted NAT type %q", r.NAT)
	}
	for _, e := range r.Endpoints {
		if !Valid(e) {
			t.Fatalf("accepted endpoint %q", e)
		}
	}
}

// FuzzEndpointRecord feeds whole records, as received from a neighbor.
func FuzzEndpointRecord(f *testing.F) {
	priv := fuzzKey(f)
	for _, p := range fuzzPayloads(f, priv.IDHex()) {
		raw, err := manifest.SignEnvelope(Context, p, priv)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add([]byte(`{"v":2,"payload":"e30=","sigs":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := Verify(raw, "a1b2c3", func(k string) bool { return k == priv.IDHex() })
		if err == nil {
			checkRecord(t, raw, r, priv.IDHex())
		}
	})
}

// FuzzEndpointPayload signs each fuzzed payload with the member key, so the
// record fields behind the signature check are reached.
func FuzzEndpointPayload(f *testing.F) {
	priv := fuzzKey(f)
	for _, p := range fuzzPayloads(f, priv.IDHex()) {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		raw, err := manifest.SignEnvelope(Context, payload, priv)
		if err != nil {
			return
		}
		var claimed uint64
		r, err := VerifyIf(raw, "a1b2c3", func(k string, seq uint64) bool { claimed = seq; return k == priv.IDHex() })
		if err != nil {
			return
		}
		checkRecord(t, raw, r, priv.IDHex())
		if claimed != r.Seq {
			t.Fatalf("accept saw seq %d, record has %d", claimed, r.Seq)
		}
	})
}

// FuzzEndpointURI checks the host filter of record endpoints.
func FuzzEndpointURI(f *testing.F) {
	for _, s := range []string{"quic://192.168.0.2:10", "tls://[2001:db8::1]:443", "quic://vpn.example.org:23235", "quic://[fe80::1%25eth0]:1",
		"quic://[::ffff:10.0.0.1]:1", "quic://-a.example:1", "quic://100.64.0.1:1", "quic://[fd00::1]:1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if !Valid(raw) {
			_ = Public(raw)
			return
		}
		if len(raw) > wirelimits.MaxBootstrapURI || Scope(raw) != "public" && Scope(raw) != "lan" {
			t.Fatalf("accepted %q", raw)
		}
	})
}
