package admin

import (
	"encoding/json"
	"net"
	"path/filepath"
	"testing"

	"github.com/yggdrasil-network/yggdrasil-go/src/config"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// yggtail (audit finding I4): an instance socket offers no addPeer or
// removePeer; the read-only upstream handlers and the instance's own stay.
func TestNewOnListenerWithoutPeerHandlers(t *testing.T) {
	cfg := config.GenerateConfig()
	if err := cfg.GenerateSelfSignedCertificate(); err != nil {
		t.Fatal(err)
	}
	c, err := core.New(cfg.Certificate, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Stop)
	l, err := net.Listen("unix", filepath.Join(t.TempDir(), "s"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewOnListener(c, nil, l, func(a *AdminSocket) error {
		return a.AddHandler("getStatus", "", nil, func(json.RawMessage) (any, error) { return "ok", nil })
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Stop() })
	for _, name := range []string{"addpeer", "removepeer"} {
		if _, ok := a.handlers[name]; ok {
			t.Errorf("%s offered", name)
		}
	}
	for _, name := range []string{"getpeers", "getself", "getstatus", "list"} {
		if _, ok := a.handlers[name]; !ok {
			t.Errorf("%s missing", name)
		}
	}
	// The upstream constructor path keeps them.
	b := &AdminSocket{handlers: map[string]handler{}}
	b.SetupAdminHandlers()
	if _, ok := b.handlers["addpeer"]; !ok {
		t.Error("upstream addPeer missing")
	}
}
