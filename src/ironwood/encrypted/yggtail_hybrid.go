package encrypted

import (
	"crypto/ed25519"
	"net"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/encrypted/internal/hybrid"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/network"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

type hybridPolicy = func(peer types.NodeID, outgoing bool, plaintext []byte) bool

type hybridDatagram struct {
	peer types.NodeID
	data []byte
}

type hybridConn struct {
	manager    *hybrid.Manager
	policy     hybridPolicy
	recv       chan hybridDatagram
	closed     chan struct{}
	readerDone chan struct{}
	closeOnce  sync.Once

	deadlineMu                  sync.Mutex
	readDeadline, writeDeadline time.Time
	deadlineChanged             chan struct{}
}

// NewHybridPacketConn selects the session protocol in spec 6.8. Policy runs
// for admission (nil plaintext) and for each application datagram. The raw
// router continues to forward traffic independently of session admission.
func NewHybridPacketConn(identity types.NodeIdentity, policy hybridPolicy, options ...network.Option) (*PacketConn, error) {
	if identity == nil || policy == nil {
		return nil, types.ErrBadKey
	}
	npc, err := network.NewPacketConn(nil, append(append([]network.Option(nil), options...), network.WithIdentity(identity))...)
	if err != nil {
		return nil, err
	}
	if npc.MTU() <= hybrid.DataOverhead || npc.MTU() >= uint64(^uint(0)>>1) {
		_ = npc.Close()
		return nil, types.ErrOversizedMessage
	}
	hc := &hybridConn{
		policy:          policy,
		recv:            make(chan hybridDatagram, 64),
		closed:          make(chan struct{}),
		readerDone:      make(chan struct{}),
		deadlineChanged: make(chan struct{}),
	}
	pc := &PacketConn{PacketConn: npc, hybrid: hc}
	hc.manager = hybrid.NewManager(identity, policy,
		func(peer types.NodeID, packet []byte) {
			select {
			case <-hc.closed:
				return
			default:
			}
			_, _ = npc.WriteTo(packet, types.Addr(peer[:]))
		},
		func(peer types.NodeID, plain []byte) {
			if len(plain) == 0 || uint64(len(plain)) > pc.MTU() {
				return
			}
			select {
			case <-hc.closed:
				return
			default:
			}
			// Keep receive backpressure local: a slow application must not
			// block session processing or delay handshake and rekey messages.
			if len(hc.recv) == cap(hc.recv) {
				return
			}
			data := append([]byte(nil), plain...)
			select {
			case hc.recv <- hybridDatagram{peer: peer, data: data}:
			default:
				clear(data)
			}
		},
	)
	hc.manager.SetMTU(int(pc.hybridMTU()))
	pc.Debug.init(pc)
	go pc.readHybridWire()
	return pc, nil
}

func (pc *PacketConn) readHybridWire() {
	hc := pc.hybrid
	defer close(hc.readerDone)
	mtu := int(pc.PacketConn.MTU())
	// The raw read API truncates to the supplied buffer. An extra byte
	// makes an oversized payload distinguishable from an exact-MTU packet.
	buf := make([]byte, mtu+1)
	for {
		n, from, err := pc.PacketConn.ReadFrom(buf)
		if err != nil {
			return
		}
		key, ok := from.(types.Addr)
		if !ok || len(key) != len(types.NodeID{}) || n > mtu {
			continue
		}
		select {
		case <-hc.closed:
			return
		default:
			hc.manager.Receive(types.NodeID(key), buf[:n])
		}
	}
}

func (hc *hybridConn) read(p []byte) (int, net.Addr, error) {
	for {
		select {
		case <-hc.closed:
			return 0, nil, types.ErrClosed
		case <-hc.readerDone:
			return 0, nil, types.ErrClosed
		default:
		}
		hc.deadlineMu.Lock()
		deadline, changed := hc.readDeadline, hc.deadlineChanged
		hc.deadlineMu.Unlock()
		var timer *time.Timer
		var expired <-chan time.Time
		if !deadline.IsZero() {
			if !time.Now().Before(deadline) {
				return 0, nil, types.ErrTimeout
			}
			timer = time.NewTimer(time.Until(deadline))
			expired = timer.C
		}
		var datagram hybridDatagram
		var err error
		var retry bool
		select {
		case datagram = <-hc.recv:
		case <-hc.closed:
			err = types.ErrClosed
		case <-hc.readerDone:
			err = types.ErrClosed
		case <-expired:
			err = types.ErrTimeout
		case <-changed:
			retry = true
		}
		if timer != nil {
			timer.Stop()
		}
		if retry {
			continue
		}
		if err != nil {
			return 0, nil, err
		}
		select {
		case <-hc.closed:
			clear(datagram.data)
			return 0, nil, types.ErrClosed
		default:
		}
		// Admission may have changed while a datagram was waiting for the
		// application to read it.
		if !hc.policy(datagram.peer, false, nil) || !hc.policy(datagram.peer, false, datagram.data) {
			clear(datagram.data)
			continue
		}
		n := copy(p, datagram.data)
		clear(datagram.data)
		return n, types.Addr(datagram.peer[:]), nil
	}
}

func (pc *PacketConn) writeHybrid(p []byte, addr net.Addr) (int, error) {
	hc := pc.hybrid
	select {
	case <-hc.closed:
		return 0, types.ErrClosed
	case <-hc.readerDone:
		return 0, types.ErrClosed
	default:
	}
	key, ok := addr.(types.Addr)
	if !ok || len(key) != len(types.NodeID{}) {
		return 0, types.ErrBadAddress
	}
	if len(p) == 0 {
		return 0, types.ErrEmptyMessage
	}
	if uint64(len(p)) > pc.MTU() {
		return 0, types.ErrOversizedMessage
	}
	hc.deadlineMu.Lock()
	deadline := hc.writeDeadline
	hc.deadlineMu.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, types.ErrTimeout
	}
	if !hc.manager.Write(types.NodeID(key), p) {
		select {
		case <-hc.closed:
			return 0, types.ErrClosed
		default:
			return 0, types.ErrBadMessage
		}
	}
	return len(p), nil
}

func (pc *PacketConn) Close() error {
	if pc.hybrid == nil {
		return pc.PacketConn.Close()
	}
	hc := pc.hybrid
	err := error(types.ErrClosed)
	hc.closeOnce.Do(func() {
		close(hc.closed)
		err = pc.PacketConn.Close()
		<-hc.readerDone
		hc.manager.Close()
		for {
			select {
			case datagram := <-hc.recv:
				clear(datagram.data)
			default:
				return
			}
		}
	})
	return err
}

func (pc *PacketConn) SetReadDeadline(t time.Time) error {
	if pc.hybrid == nil {
		return pc.PacketConn.SetReadDeadline(t)
	}
	hc := pc.hybrid
	hc.deadlineMu.Lock()
	defer hc.deadlineMu.Unlock()
	hc.readDeadline = t
	close(hc.deadlineChanged)
	hc.deadlineChanged = make(chan struct{})
	return nil
}

func (pc *PacketConn) SetWriteDeadline(t time.Time) error {
	if pc.hybrid == nil {
		return pc.PacketConn.SetWriteDeadline(t)
	}
	hc := pc.hybrid
	hc.deadlineMu.Lock()
	defer hc.deadlineMu.Unlock()
	hc.writeDeadline = t
	return nil
}

func (pc *PacketConn) SetDeadline(t time.Time) error {
	if err := pc.SetReadDeadline(t); err != nil {
		return err
	}
	return pc.SetWriteDeadline(t)
}

func (hc *hybridConn) debugSessions() []DebugSessionInfo {
	snapshots := hc.manager.Snapshot()
	infos := make([]DebugSessionInfo, 0, len(snapshots))
	for _, s := range snapshots {
		infos = append(infos, DebugSessionInfo{
			Key:    append(ed25519.PublicKey(nil), s.Peer[:]...),
			Uptime: time.Since(s.Since),
			RX:     s.RX, TX: s.TX,
		})
	}
	return infos
}

func (pc *PacketConn) hybridMTU() uint64 { return pc.PacketConn.MTU() - hybrid.DataOverhead }
