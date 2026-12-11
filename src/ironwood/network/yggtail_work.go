package network

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const (
	routingSignRate      = 64
	routingSignBurst     = 128
	routingVerifyRate    = 256
	routingVerifyBurst   = 1024
	pathSignRate         = 64
	pathSignBurst        = 128
	pathVerifyRate       = 128
	pathVerifyBurst      = 256
	routingWorkRetention = 4 * time.Second
	routingMaxPathHops   = 1024
)

type routingBucket struct {
	at     time.Time
	credit int64
}

func (b *routingBucket) charge(now time.Time, rate, burst, operations int) bool {
	if operations <= 0 || operations > burst {
		return false
	}
	capacity := int64(burst) * int64(time.Second)
	if b.at.IsZero() {
		b.at = now
		b.credit = capacity
	} else if elapsed := now.Sub(b.at); elapsed > 0 {
		// Clamp elapsed before multiplying to avoid overflow.
		b.credit = min(capacity, b.credit+int64(rate)*int64(min(elapsed, routingWorkRetention)))
		b.at = now
	}
	cost := int64(operations) * int64(time.Second)
	if b.credit < cost {
		return false
	}
	b.credit -= cost
	return true
}

// routingWork belongs to one authenticated neighbor ID, regardless of its
// parallel links. Its readers and the router actor may both charge operations.
// Path lookups and notifications travel over several hops, so a remote node
// can make an honest neighbor relay them; their separate buckets keep that
// node from using up the work reserved for the neighbor's tree messages.
type routingWork struct {
	mu           sync.Mutex
	sign, verify routingBucket // tree messages of the neighbor itself
	pathSign     routingBucket // answers to relayed lookups
	pathVerify   routingBucket // relayed notifications
	idleUntil    time.Time     // owned by the peers actor
	idleTimer    *time.Timer
}

func (w *routingWork) charge(now time.Time, b *routingBucket, rate, burst, operations int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return b.charge(now, rate, burst, operations)
}

// allowTreeWork charges the signature work a tree message causes.
func (w *routingWork) allowTreeWork(now time.Time, kind wirePacketType) bool {
	switch kind {
	case wireProtoSigReq:
		return w.charge(now, &w.sign, routingSignRate, routingSignBurst, 1)
	case wireProtoSigRes:
		return w.charge(now, &w.verify, routingVerifyRate, routingVerifyBurst, 1)
	case wireProtoAnnounce:
		return w.charge(now, &w.verify, routingVerifyRate, routingVerifyBurst, 2)
	default:
		return true
	}
}

// waitTreeWork runs in the link's reader and delays a tree message until its
// neighbor has credit. Tree messages are sent once over a reliable link: a
// dropped announcement would be missing until its next sequence number.
func (p *peer) waitTreeWork(kind wirePacketType) {
	if p.routingWork == nil { // Preserve the upstream suite behavior.
		return
	}
	for !p.routingWork.allowTreeWork(time.Now(), kind) {
		time.Sleep(time.Second / routingSignRate)
	}
}

func (p *peer) allowPathSign(now time.Time) bool {
	return p.routingWork == nil || p.routingWork.charge(now, &p.routingWork.pathSign, pathSignRate, pathSignBurst, 1)
}

func (p *peer) allowPathVerify(now time.Time) bool {
	return p.routingWork == nil || p.routingWork.charge(now, &p.routingWork.pathVerify, pathVerifyRate, pathVerifyBurst, 1)
}

// Signed routing fields have fixed suite-dependent proof lengths. Path
// fields have bounded hop counts and a conservative maximum encoded size.
func routingMaxSize(suite types.IdentitySuite, kind wirePacketType) int {
	if suite.InlineKeySize() == 0 {
		return 0
	}
	proof := 1 + suite.InlineKeySize() + suite.SignatureSize()
	word := binary.MaxVarintLen64
	path := routingMaxPathHops*word + 1
	switch kind {
	case wireProtoSigReq:
		return 2 * word
	case wireProtoSigRes:
		return 3*word + proof
	case wireProtoAnnounce:
		return 64 + 3*word + 2*proof
	case wireProtoPathLookup:
		return 64 + path
	case wireProtoPathNotify:
		return 64 + 2*word + 2*path + proof
	case wireProtoPathBroken:
		return 64 + word + path
	default:
		return 0
	}
}

func (p *peer) routingSizeOK(kind wirePacketType, size int) bool {
	if p.routingWork == nil {
		return true
	}
	maxSize := routingMaxSize(p.peers.core.crypto.identity.Suite(), kind)
	return maxSize == 0 || size <= maxSize
}

func (p *peer) routingPathsOK(paths ...[]peerPort) bool {
	if p.routingWork == nil {
		return true
	}
	for _, path := range paths {
		if len(path) > routingMaxPathHops {
			return false
		}
	}
	return true
}

func (p *peer) routingPacketPathsOK(data wireEncodeable) bool {
	switch message := data.(type) {
	case *pathLookup:
		return p.routingPathsOK(message.from)
	case *pathNotify:
		return p.routingPathsOK(message.path, message.info.path)
	case *pathBroken:
		return p.routingPathsOK(message.path)
	default:
		return true
	}
}
