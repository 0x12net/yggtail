package admin

import (
	"fmt"
	"net/url"
)

type AddPeerRequest struct {
	Uri   string `json:"uri"`
	Sintf string `json:"interface,omitempty"`
}

type AddPeerResponse struct{}

func (a *AdminSocket) addPeerHandler(req *AddPeerRequest, _ *AddPeerResponse) error {
	// yggtail: apply the instance policy before dialing an admin-supplied URI.
	if check := a.config.validatePeer; check != nil {
		// yggtail: an interface-bound dial skips PeerFilter for link-local
		// addresses; only multicast beacons may bind one.
		if req.Sintf != "" {
			return fmt.Errorf("the interface argument is not supported")
		}
		if err := check(req.Uri); err != nil {
			return err
		}
	}
	u, err := url.Parse(req.Uri)
	if err != nil {
		return fmt.Errorf("unable to parse peering URI: %w", err)
	}
	return a.core.AddPeer(u, req.Sintf)
}
