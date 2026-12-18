package endpoints

import (
	"bytes"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

// Records share the strict envelope of section 5.2: an issued record
// verifies, the same record padded or with an unknown field does not.
func TestRecordStrictEnvelope(t *testing.T) {
	priv, err := keys.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	r, raw, err := Issue(t.TempDir(), "a1b2c3", priv, []string{"quic://192.168.0.2:10"}, "cone", false)
	if err != nil {
		t.Fatal(err)
	}
	isMember := func(k string) bool { return k == r.Key }
	if _, err := Verify(raw, "a1b2c3", isMember); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		append(bytes.Clone(raw), ' '),
		bytes.Replace(raw, []byte(`{"v":2,`), []byte(`{"v":2,"x":1,`), 1),
	} {
		if _, err := Verify(bad, "a1b2c3", isMember); err == nil {
			t.Fatalf("accepted %.40q", bad)
		}
	}
}
