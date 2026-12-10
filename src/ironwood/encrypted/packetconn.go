package encrypted

import (
	"crypto/ed25519"
	"net"

	"github.com/Arceliar/phony"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/network"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

type PacketConn struct {
	actor phony.Inbox
	*network.PacketConn
	secretEd  edPriv
	secretBox boxPriv
	groupAuth groupAuth
	sessions  sessionManager
	network   netManager
	Debug     Debug
	hybrid    *hybridConn // yggtail: selected endpoint session protocol
}

// NewPacketConn returns a *PacketConn struct which implements the types.PacketConn interface.
func NewPacketConn(secret ed25519.PrivateKey, options ...network.Option) (*PacketConn, error) {
	return newPacketConn(secret, groupAuth{}, options...)
}

// NewPacketConnWithPassword returns a *PacketConn that only completes handshakes
// with peers configured with the same password. The packet format is unchanged;
// the password is folded into the handshake signature preimage.
func NewPacketConnWithPassword(secret ed25519.PrivateKey, password string, options ...network.Option) (*PacketConn, error) {
	return newPacketConn(secret, newGroupAuth(password), options...)
}

func newPacketConn(secret ed25519.PrivateKey, auth groupAuth, options ...network.Option) (*PacketConn, error) {
	// yggtail: the upstream session converts the Ed25519 identity to X25519.
	if len(secret) != ed25519.PrivateKeySize {
		return nil, types.ErrBadKey
	}
	npc, err := network.NewPacketConn(secret, options...)
	if err != nil {
		return nil, err
	}
	if _, ok := npc.IdentitySuite().(types.Ed25519Suite); !ok || !secret.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(npc.LocalAddr().(types.Addr))) {
		_ = npc.Close()
		return nil, types.ErrBadKey
	}
	pc := &PacketConn{PacketConn: npc, groupAuth: auth}
	copy(pc.secretEd[:], secret[:])
	pc.secretBox = *pc.secretEd.toBox()
	pc.sessions.init(pc)
	pc.network.init(pc)
	pc.Debug.init(pc)
	return pc, nil
}

func (pc *PacketConn) ReadFrom(p []byte) (n int, from net.Addr, err error) {
	if pc.hybrid != nil { // yggtail: use the selected hybrid session protocol.
		return pc.hybrid.read(p)
	}
	pc.network.read()
	info := <-pc.network.readCh
	if info.err != nil {
		err = info.err
		return
	}
	n, from = len(info.data), types.Addr(info.from.asKey())
	if n > len(p) {
		n = len(p)
	}
	copy(p, info.data[:n])
	freeBytes(info.data)
	return
}

func (pc *PacketConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if pc.hybrid != nil { // yggtail: use the selected hybrid session protocol.
		return pc.writeHybrid(p, addr)
	}
	select {
	case <-pc.network.closed:
		return 0, types.ErrClosed
	default:
	}
	destKey, ok := addr.(types.Addr)
	if !ok || len(destKey) != edPubSize {
		return 0, types.ErrBadAddress
	}
	if uint64(len(p)) > pc.MTU() {
		return 0, types.ErrOversizedMessage
	}
	n = len(p)
	var dest edPub
	copy(dest[:], destKey)
	pc.sessions.writeTo(dest, append(allocBytes(0), p...))
	return
}

// MTU returns the maximum transmission unit of the PacketConn, i.e. maximum safe message size to send over the network.
func (pc *PacketConn) MTU() uint64 {
	if pc.hybrid != nil { // yggtail: hybrid data has a distinct wire overhead.
		return pc.hybridMTU()
	}
	return pc.PacketConn.MTU() - sessionTrafficOverhead
}
