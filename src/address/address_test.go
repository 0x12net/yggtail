package address

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestAddress_Address_IsValid(t *testing.T) {
	var address Address
	_, _ = rand.Read(address[:])

	address[0] = 0

	if address.IsValid() {
		t.Fatal("invalid address marked as valid")
	}

	address[0] = 0x03

	if address.IsValid() {
		t.Fatal("invalid address marked as valid")
	}

	address[0] = 0x02

	if !address.IsValid() {
		t.Fatal("valid address marked as invalid")
	}
}

func TestAddress_Subnet_IsValid(t *testing.T) {
	var subnet Subnet
	_, _ = rand.Read(subnet[:])

	subnet[0] = 0

	if subnet.IsValid() {
		t.Fatal("invalid subnet marked as valid")
	}

	subnet[0] = 0x02

	if subnet.IsValid() {
		t.Fatal("invalid subnet marked as valid")
	}

	subnet[0] = 0x03

	if !subnet.IsValid() {
		t.Fatal("valid subnet marked as invalid")
	}
}

func TestAddress_AddrForKey(t *testing.T) {
	publicKey := ed25519.PublicKey{
		189, 186, 207, 216, 34, 64, 222, 61, 205, 18, 57, 36, 203, 181, 82, 86,
		251, 141, 171, 8, 170, 152, 227, 5, 82, 138, 184, 79, 65, 158, 110, 251,
	}

	expectedAddress := Address{
		2, 0, 132, 138, 96, 79, 187, 126, 67, 132, 101, 219, 141, 182, 104, 149,
	}

	if *AddrForKey(publicKey) != expectedAddress {
		t.Fatal("invalid address returned")
	}
}

func TestAddress_SubnetForKey(t *testing.T) {
	publicKey := ed25519.PublicKey{
		189, 186, 207, 216, 34, 64, 222, 61, 205, 18, 57, 36, 203, 181, 82, 86,
		251, 141, 171, 8, 170, 152, 227, 5, 82, 138, 184, 79, 65, 158, 110, 251,
	}

	expectedSubnet := Subnet{3, 0, 132, 138, 96, 79, 187, 126}

	if *SubnetForKey(publicKey) != expectedSubnet {
		t.Fatal("invalid subnet returned")
	}
}

func TestAddress_Address_GetKey(t *testing.T) {
	address := Address{
		2, 0, 132, 138, 96, 79, 187, 126, 67, 132, 101, 219, 141, 182, 104, 149,
	}

	expectedPublicKey := ed25519.PublicKey{
		189, 186, 207, 216, 34, 64, 222, 61,
		205, 18, 57, 36, 203, 181, 127, 255,
		255, 255, 255, 255, 255, 255, 255, 255,
		255, 255, 255, 255, 255, 255, 255, 255,
	}

	if !bytes.Equal(address.GetKey(), expectedPublicKey) {
		t.Fatal("invalid public key returned")
	}
}

func TestAddress_Subnet_GetKey(t *testing.T) {
	subnet := Subnet{3, 0, 132, 138, 96, 79, 187, 126}

	expectedPublicKey := ed25519.PublicKey{
		189, 186, 207, 216, 34, 64, 255, 255,
		255, 255, 255, 255, 255, 255, 255, 255,
		255, 255, 255, 255, 255, 255, 255, 255,
		255, 255, 255, 255, 255, 255, 255, 255,
	}

	if !bytes.Equal(subnet.GetKey(), expectedPublicKey) {
		t.Fatal("invalid public key returned")
	}
}

// yggtail: scheme v2 vectors are computed independently from the spec
// (BLAKE2b-256("yggtail-addr-v1" || key), type nibble, 92 or 28 hash bits).
func TestNetworkScheme(t *testing.T) {
	t.Cleanup(resetNetworkForTest)
	id := [3]byte{0xa1, 0xb2, 0xc3}
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	for i := range key {
		key[i] = byte(i)
	}
	h := blake2b.Sum256(append([]byte("yggtail-addr-v1"), key...))
	hexHash := hex.EncodeToString(h[:])
	wantAddr := "fda1b2c30" + hexHash[:23]
	wantSubnet := "fda1b2c31" + hexHash[:7]
	addr := NodeAddr(id, key)
	subnet := NodeSubnet(id, key)
	if hex.EncodeToString(addr[:]) != wantAddr || hex.EncodeToString(subnet[:]) != wantSubnet {
		t.Fatalf("got %x %x, want %s %s", addr[:], subnet[:], wantAddr, wantSubnet)
	}
	if NodeAddr(id, key[:31]) != nil || NodeSubnet(id, nil) != nil {
		t.Fatal("short key accepted")
	}
	if p := NetworkPrefix(id); p != [4]byte{0xfd, 0xa1, 0xb2, 0xc3} {
		t.Fatal(p)
	}
	// Without SetNetwork the process keeps the upstream scheme.
	if NetworkSet() || addr.IsValid() || subnet.IsValid() || PrefixLength() != 7 || AddrForKey(key)[0] != 0x02 {
		t.Fatal("upstream scheme changed before SetNetwork")
	}
	SetNetwork(id)
	if *AddrForKey(key) != *addr || *SubnetForKey(key) != *subnet || PrefixLength() != 32 || !bytes.Equal(GetPrefix(), []byte{0xfd, 0xa1, 0xb2, 0xc3}) {
		t.Fatal("process scheme differs from the pure functions")
	}
	if !addr.IsValid() || !subnet.IsValid() || addr.GetKey() != nil {
		t.Fatal("own network rejected")
	}
	var a Address
	var s Subnet
	copy(a[:], addr[:])
	copy(s[:], subnet[:])
	a[4] = 0x1f // type 1 is a subnet, not a node address
	s[4] = 0x0f // type 0 is a node address, not a subnet
	if a.IsValid() || s.IsValid() {
		t.Fatal("type nibble ignored")
	}
	for typ := byte(2); typ <= 0xf; typ++ {
		a[4], s[4] = typ<<4, typ<<4
		if a.IsValid() || s.IsValid() {
			t.Fatalf("reserved type %x accepted", typ)
		}
	}
	other := NodeAddr([3]byte{0xa1, 0xb2, 0xc4}, key)
	if other.IsValid() {
		t.Fatal("foreign network accepted")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("second SetNetwork succeeded")
		}
	}()
	SetNetwork(id)
}

// yggtail: the ID is the digest from the NIST ML-DSA-65 key-generation
// vector (ACVP tcId 26). The address hash consumes that 32-byte digest.
func TestMLDSAIDAddressVector(t *testing.T) {
	raw, err := hex.DecodeString("2e1ce7bf4fa9e8fe95222ee73e72656b3fda0c15b5f0fc0f5906f4a20254c9e7")
	if err != nil {
		t.Fatal(err)
	}
	id := types.NodeID(raw)
	netID := [3]byte{0xa1, 0xb2, 0xc3}
	a := NodeAddrForID(netID, id)
	s := NodeSubnetForID(netID, id)
	if got := hex.EncodeToString(a[:]); got != "fda1b2c304b426a125e6d7218534cd2e" {
		t.Fatalf("address %s", got)
	}
	if got := hex.EncodeToString(s[:]); got != "fda1b2c314b426a1" {
		t.Fatalf("subnet %s", got)
	}
	if *NodeAddr(netID, ed25519.PublicKey(raw)) != *a || *NodeSubnet(netID, ed25519.PublicKey(raw)) != *s {
		t.Fatal("compatibility wrappers differ from typed ID derivation")
	}
}
