package core

import (
	"crypto/ed25519"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

func TestLegacySessionsRejectUnrelatedIdentity(t *testing.T) {
	cfg := config.GenerateConfig()
	require_NoError(t, cfg.GenerateSelfSignedCertificate())
	_, sk, err := ed25519.GenerateKey(nil)
	require_NoError(t, err)
	identity, err := types.NewEd25519Identity(sk)
	require_NoError(t, err)
	if c, err := New(cfg.Certificate, nil, Identity{identity}); err == nil {
		c.Stop()
		t.Fatal("legacy session accepted a separate identity")
	}
}
