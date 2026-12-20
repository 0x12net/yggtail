package ext

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

var subtypes = map[string]byte{
	"ManifestHave":    ManifestHave,
	"ManifestGet":     ManifestGet,
	"ManifestData":    ManifestData,
	"EndpointDigest":  EndpointDigest,
	"EndpointGet":     EndpointGet,
	"EndpointRecords": EndpointRecords,
	"ObservedReq":     ObservedReq,
	"ObservedResp":    ObservedResp,
	"PunchOffer":      PunchOffer,
	"PunchAnswer":     PunchAnswer,
}

// The subtype table of section 6.1 is the wire contract: every row names a
// constant of this package with the same value, and every constant has a row.
func TestSubtypesMatchSpec(t *testing.T) {
	f, err := os.Open("../../../docs/spec/06-protocols.md")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	row := regexp.MustCompile("^\\| `0x([0-9a-f]{2})` \\| `(\\w+)` \\|")
	seen := map[string]bool{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		m := row.FindStringSubmatch(s.Text())
		if m == nil {
			continue
		}
		v, _ := strconv.ParseUint(m[1], 16, 8)
		got, ok := subtypes[m[2]]
		if !ok || got != byte(v) {
			t.Errorf("spec row %s = 0x%s: constant %v %#x", m[2], m[1], ok, got)
		}
		seen[m[2]] = true
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	for name := range subtypes {
		if !seen[name] {
			t.Errorf("%s has no row in section 6.1", name)
		}
	}
}

// IsManifest selects exactly 0x01-0x03, the subtypes a pending node and a
// just-removed key may use (invariants 1 and 12).
func TestIsManifest(t *testing.T) {
	for v := range 256 {
		want := v == int(ManifestHave) || v == int(ManifestGet) || v == int(ManifestData)
		if IsManifest(byte(v)) != want {
			t.Errorf("IsManifest(%#x) = %v", v, !want)
		}
	}
}

// Section 6.1: a body is at most 60 KiB, and one EndpointRecords message
// carries at least four records of the largest size.
func TestBodyLimit(t *testing.T) {
	if MaxBodySize != 60*1024 {
		t.Fatalf("MaxBodySize %d, want 60 KiB", MaxBodySize)
	}
	four := len(`{"r":[]}`) + 4*wirelimits.MaxEndpointRecord + 3
	if four > MaxBodySize {
		t.Fatalf("four endpoint records need %d bytes, body limit %d", four, MaxBodySize)
	}
	if wirelimits.MaxEndpointRecord != 13186 {
		t.Fatalf("largest endpoint record %d bytes, section 6.1 says 13,186", wirelimits.MaxEndpointRecord)
	}
}
