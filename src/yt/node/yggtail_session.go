package node

import (
	"encoding/hex"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/ext"
)

// allowSession is evaluated before allocating session state and again for
// each application datagram. Pending and grace are neighbor-only exceptions.
func (n *runtimeNode) allowSession(id types.NodeID, outgoing bool, subtype *byte, data bool, neighbor, outboundNeighbor bool) bool {
	v := n.view.Load()
	if v == nil || id == v.selfID {
		return false
	}
	// The member lookup runs for every datagram: by NodeID, without hex.
	_, member := v.ids[id]
	if v.active && member {
		return true
	}
	if data || (v.active && !n.inGrace(hex.EncodeToString(id[:]), time.Now())) || (!v.active && v.serial != 0 && !member) {
		return false
	}
	if !neighbor {
		return false
	}
	if !v.active {
		return outboundNeighbor && (v.serial == 0 || member) && (subtype == nil || ext.IsManifest(*subtype))
	}
	if subtype == nil {
		return true
	}
	if outgoing {
		return *subtype == ext.ManifestHave || *subtype == ext.ManifestData
	}
	return *subtype == ext.ManifestGet
}
