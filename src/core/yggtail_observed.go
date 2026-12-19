package core

// yggtail: link IDs for observed-address reports (section 6.5, section 11
// item 6).

import (
	"crypto/tls"
	"encoding/hex"
	"net"
)

// observedLinkLabel is the TLS exporter label of the observed-link ID. Both
// ends of one TLS session derive the same ID, so a report about a link can
// be matched to it on either side of a NAT.
const observedLinkLabel = "EXPORTER-yggtail-observed-link-v1"

func exportedLinkID(state tls.ConnectionState) string {
	id, err := state.ExportKeyingMaterial(observedLinkLabel, nil, 16)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(id)
}

// observedLinkID returns the observed-link ID of a tls or quic link, or ""
// for other transports.
func observedLinkID(conn net.Conn) string {
	switch c := conn.(type) {
	case *tls.Conn:
		return exportedLinkID(c.ConnectionState())
	case *linkQUICStream:
		return c.linkID
	}
	return ""
}
