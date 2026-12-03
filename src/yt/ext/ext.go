// Package ext defines yggtail encrypted session message types.
package ext

import "github.com/yggdrasil-network/yggdrasil-go/src/core"

const (
	MaxBodySize          = core.MaxExtBodySize
	ManifestHave    byte = 0x01
	ManifestGet     byte = 0x02
	ManifestData    byte = 0x03
	EndpointDigest  byte = 0x10
	EndpointGet     byte = 0x11
	EndpointRecords byte = 0x12
	ObservedReq     byte = 0x20
	ObservedResp    byte = 0x21
	PunchOffer      byte = 0x30
	PunchAnswer     byte = 0x31
)

func IsManifest(subtype byte) bool {
	return ManifestHave <= subtype && subtype <= ManifestData
}
