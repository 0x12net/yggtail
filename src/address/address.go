// Package address contains the types used by yggdrasil to represent IPv6 addresses or prefixes, as well as functions for working with these types.
// Of particular importance are the functions used to derive addresses or subnets from a NodeID, or to get the NodeID and bitmask of the bits visible from an address, which is needed for DHT searches.
package address

import (
	"crypto/ed25519"
	"sync/atomic"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"

	"golang.org/x/crypto/blake2b"
)

// Address represents an IPv6 address in the yggdrasil address range.
type Address [16]byte

// Subnet represents an IPv6 /64 subnet in the yggdrasil subnet range.
type Subnet [8]byte

// GetPrefix returns the address prefix used by yggdrasil.
// The current implementation requires this to be a multiple of 8 bits + 7 bits.
// The 8th bit of the last byte is used to signal nodes (0) or /64 prefixes (1).
// Nodes that configure this differently will be unable to communicate with each other using IP packets, though routing and the DHT machinery *should* still work.
func GetPrefix() []byte {
	// yggtail: scheme v2 returns the 4-byte fd<id> network prefix.
	if id := networkID.Load(); id != nil {
		p := NetworkPrefix(*id)
		return p[:]
	}
	return []byte{0x02}
}

// yggtail: the network of scheme v2 is fixed once per process before the core starts.
var networkID atomic.Pointer[[3]byte]

const addrContext = "yggtail-addr-v1"

// SetNetwork switches the process to address scheme v2 for the given network id.
// yggtail: a repeated call panics.
func SetNetwork(id [3]byte) {
	if !networkID.CompareAndSwap(nil, &id) {
		panic("address network already set")
	}
}

// NetworkSet reports whether SetNetwork was called.
// yggtail: core uses it to select the key transform of scheme v2.
func NetworkSet() bool { return networkID.Load() != nil }

// PrefixLength returns the length of the route that covers all addresses of the network.
// yggtail: tun installs the node address with this mask.
func PrefixLength() int {
	if NetworkSet() {
		return 32
	}
	return 8*len(GetPrefix()) - 1
}

// NetworkPrefix returns fd<id>, the first 32 bits of every address of a scheme v2 network.
func NetworkPrefix(id [3]byte) [4]byte {
	return [4]byte{0xfd, id[0], id[1], id[2]}
}

func keyHash(id types.NodeID) [32]byte {
	return blake2b.Sum256(append([]byte(addrContext), id[:]...))
}

// NodeAddr derives the scheme v2 node address: fd, the network id, type 0 and 92 hash bits.
func NodeAddr(id [3]byte, publicKey ed25519.PublicKey) *Address {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil
	}
	return NodeAddrForID(id, types.NodeID(publicKey))
}

// NodeAddrForID derives the scheme v2 address from the full routing ID.
// yggtail: ML-DSA public keys are hashed to IDs before this address hash.
func NodeAddrForID(id [3]byte, nodeID types.NodeID) *Address {
	h := keyHash(nodeID)
	var a Address
	p := NetworkPrefix(id)
	copy(a[:], p[:])
	a[4] = h[0] >> 4
	for i := 5; i < len(a); i++ {
		a[i] = h[i-5]<<4 | h[i-4]>>4
	}
	return &a
}

// NodeSubnet derives the scheme v2 node /64: fd, the network id, type 1 and 28 hash bits.
func NodeSubnet(id [3]byte, publicKey ed25519.PublicKey) *Subnet {
	if len(publicKey) != ed25519.PublicKeySize {
		return nil
	}
	return NodeSubnetForID(id, types.NodeID(publicKey))
}

// NodeSubnetForID derives the scheme v2 subnet from the full routing ID.
func NodeSubnetForID(id [3]byte, nodeID types.NodeID) *Subnet {
	a := NodeAddrForID(id, nodeID)
	var s Subnet
	copy(s[:], a[:])
	s[4] |= 0x10
	return &s
}

// IsValid returns true if an address falls within the range used by nodes in the network.
func (a *Address) IsValid() bool {
	if id := networkID.Load(); id != nil {
		p := NetworkPrefix(*id)
		return [4]byte(a[:4]) == p && a[4]>>4 == 0
	}
	prefix := GetPrefix()
	for idx := range prefix {
		if (*a)[idx] != prefix[idx] {
			return false
		}
	}
	return true
}

// IsValid returns true if a prefix falls within the range usable by the network.
func (s *Subnet) IsValid() bool {
	if id := networkID.Load(); id != nil {
		p := NetworkPrefix(*id)
		return [4]byte(s[:4]) == p && s[4]>>4 == 1
	}
	prefix := GetPrefix()
	l := len(prefix)
	for idx := range prefix[:l-1] {
		if (*s)[idx] != prefix[idx] {
			return false
		}
	}
	return (*s)[l-1] == prefix[l-1]|0x01
}

// AddrForKey takes an ed25519.PublicKey as an argument and returns an *Address.
// This function returns nil if the key length is not ed25519.PublicKeySize.
// This address begins with the contents of GetPrefix(), with the last bit set to 0 to indicate an address.
// The following 8 bits are set to the number of leading 1 bits in the bitwise inverse of the public key.
// The bitwise inverse of the key, excluding the leading 1 bits and the first leading 0 bit, is truncated to the appropriate length and makes up the remainder of the address.
func AddrForKey(publicKey ed25519.PublicKey) *Address {
	// yggtail: scheme v2 derives addresses from a hash of the key.
	if id := networkID.Load(); id != nil {
		return NodeAddr(*id, publicKey)
	}
	// 128 bit address
	// Begins with prefix
	// Next bit is a 0
	// Next 7 bits, interpreted as a uint, are # of leading 1s in the NodeID
	// Leading 1s and first leading 0 of the NodeID are truncated off
	// The rest is appended to the IPv6 address (truncated to 128 bits total)
	if len(publicKey) != ed25519.PublicKeySize {
		return nil
	}
	var buf [ed25519.PublicKeySize]byte
	copy(buf[:], publicKey)
	for idx := range buf {
		buf[idx] = ^buf[idx]
	}
	var addr Address
	var temp = make([]byte, 0, 32)
	done := false
	ones := byte(0)
	bits := byte(0)
	nBits := 0
	for idx := range 8 * len(buf) {
		bit := (buf[idx/8] & (0x80 >> byte(idx%8))) >> byte(7-(idx%8))
		if !done && bit != 0 {
			ones++
			continue
		}
		if !done && bit == 0 {
			done = true
			continue // FIXME? this assumes that ones <= 127, probably only worth changing by using a variable length uint64, but that would require changes to the addressing scheme, and I'm not sure ones > 127 is realistic
		}
		bits = (bits << 1) | bit
		nBits++
		if nBits == 8 {
			nBits = 0
			temp = append(temp, bits)
		}
	}
	prefix := GetPrefix()
	copy(addr[:], prefix[:])
	addr[len(prefix)] = ones
	copy(addr[len(prefix)+1:], temp)
	return &addr
}

// SubnetForKey takes an ed25519.PublicKey as an argument and returns a *Subnet.
// This function returns nil if the key length is not ed25519.PublicKeySize.
// The subnet begins with the address prefix, with the last bit set to 1 to indicate a prefix.
// The following 8 bits are set to the number of leading 1 bits in the bitwise inverse of the key.
// The bitwise inverse of the key, excluding the leading 1 bits and the first leading 0 bit, is truncated to the appropriate length and makes up the remainder of the subnet.
func SubnetForKey(publicKey ed25519.PublicKey) *Subnet {
	// yggtail: scheme v2 derives subnets from a hash of the key.
	if id := networkID.Load(); id != nil {
		return NodeSubnet(*id, publicKey)
	}
	// Exactly as the address version, with two exceptions:
	//  1) The first bit after the fixed prefix is a 1 instead of a 0
	//  2) It's truncated to a subnet prefix length instead of 128 bits
	addr := AddrForKey(publicKey)
	if addr == nil {
		return nil
	}
	var snet Subnet
	copy(snet[:], addr[:])
	prefix := GetPrefix() // nolint:staticcheck
	snet[len(prefix)-1] |= 0x01
	return &snet
}

// GetKey returns the partial ed25519.PublicKey for the Address.
// This is used for key lookup.
// yggtail: scheme v2 addresses are one-way hashes; the result is nil and keys come from the manifest.
func (a *Address) GetKey() ed25519.PublicKey {
	if NetworkSet() {
		return nil
	}
	var key [ed25519.PublicKeySize]byte
	prefix := GetPrefix() // nolint:staticcheck
	ones := int(a[len(prefix)])
	for idx := range ones {
		key[idx/8] |= 0x80 >> byte(idx%8)
	}
	keyOffset := ones + 1
	addrOffset := 8*len(prefix) + 8
	for idx := addrOffset; idx < 8*len(a); idx++ {
		bits := a[idx/8] & (0x80 >> byte(idx%8))
		bits <<= byte(idx % 8)
		keyIdx := keyOffset + (idx - addrOffset)
		bits >>= byte(keyIdx % 8)
		idx := keyIdx / 8
		if idx >= len(key) {
			break
		}
		key[idx] |= bits
	}
	for idx := range key {
		key[idx] = ^key[idx]
	}
	return ed25519.PublicKey(key[:])
}

// GetKey returns the partial ed25519.PublicKey for the Subnet.
// This is used for key lookup.
func (s *Subnet) GetKey() ed25519.PublicKey {
	var addr Address
	copy(addr[:], s[:])
	return addr.GetKey()
}
