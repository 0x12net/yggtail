package multicast

import (
	"crypto/ed25519"
	"regexp"
)

func (m *Multicast) _applyOption(opt SetupOption) {
	switch v := opt.(type) {
	case MulticastInterface:
		m.config._interfaces[v] = struct{}{}
	case BeaconCodec: // yggtail: replace both wire-format operations together.
		m.config.codec = &v
	case InterfaceFilter: // yggtail: apply include and exclude globs to newly appearing interfaces.
		m.config.filter = v
	case GroupAddress:
		m.config._groupAddr = v
	}
}

type SetupOption interface {
	isSetupOption()
}

type MulticastInterface struct {
	Regex    *regexp.Regexp
	Beacon   bool
	Listen   bool
	Port     uint16
	Priority uint8
	Password string
}

type GroupAddress string

func (a MulticastInterface) isSetupOption() {}
func (a GroupAddress) isSetupOption()       {}

// BeaconCodec supplies both packet operations for a private discovery protocol.
// yggtail: the default advertisement still applies when this option is absent.
type BeaconCodec struct {
	Encode func(uint16) [][]byte
	// Decode returns the advertised port, the sender key and whether to dial it.
	Decode func([]byte) (uint16, ed25519.PublicKey, bool)
}

func (BeaconCodec) isSetupOption() {}

// InterfaceFilter refines the configured multicast interface selection.
// yggtail: evaluate globs on every interface rescan.
type InterfaceFilter func(string) bool

func (InterfaceFilter) isSetupOption() {}
