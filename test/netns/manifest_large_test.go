//go:build linux && netns

package netns

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
)

func TestLargeManifestTransfer(t *testing.T) {
	// The script calls this binary back to grow network.signed to the limit.
	if path := os.Getenv("YGGTAIL_PAD_ENVELOPE"); path != "" {
		if err := padEnvelope(path, os.Getenv("YGGTAIL_PAD_ROOT_KEY")); err != nil {
			t.Fatal(err)
		}
		return
	}
	dir, bin := benchTools(t, "YGGTAIL_BIN", "yggtail")
	testbin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(run(t, filepath.Join(dir, "manifest_large.sh"), bin, t.TempDir(), strconv.Itoa(manifest.MaxEnvelope), testbin))
}

// padEnvelope re-signs the payload of the envelope at path, padded with
// whitespace to the payload limit, with the root key and seven keys nodes do
// not trust: the only maximum-size envelope the strict form of section 5.2
// allows.
func padEnvelope(path, rootKey string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	e, err := manifest.ParseEnvelope(raw)
	if err != nil {
		return err
	}
	root, err := keys.LoadMLDSA65(rootKey)
	if err != nil {
		return err
	}
	signers := []*keys.MLDSA65Identity{root}
	for len(signers) < 8 {
		k, err := keys.GenerateMLDSA65()
		if err != nil {
			return err
		}
		signers = append(signers, k)
	}
	if len(e.Payload) > manifest.MaxPayload {
		return errors.New("payload over the limit")
	}
	payload := append(bytes.Clone(e.Payload), bytes.Repeat([]byte(" "), manifest.MaxPayload-len(e.Payload))...)
	out, err := manifest.SignRootEnvelope(payload, signers...)
	if err != nil {
		return err
	}
	if len(out) != manifest.MaxEnvelope {
		return errors.New("padded envelope is not at the limit")
	}
	return os.WriteFile(path, out, 0600)
}
