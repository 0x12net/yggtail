package hybrid

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	dataType       = 7
	dataHeaderSize = 26
	DataOverhead   = dataHeaderSize + chacha20poly1305.Overhead
	softPackets    = 1 << 30
	hardPackets    = 1 << 31
	softBytes      = 64 << 30
	hardBytes      = 128 << 30
)

var errData = errors.New("invalid hybrid session data")

// ReplayWindow is updated only after authentication. Bit zero represents the
// highest accepted sequence and increasing positions represent older packets.
type ReplayWindow struct {
	highest     uint64
	bits        [16]uint64
	initialized bool
}

func (w *ReplayWindow) permits(seq uint64) bool {
	if !w.initialized || seq > w.highest {
		return true
	}
	delta := w.highest - seq
	return delta < 1024 && w.bits[delta/64]&(uint64(1)<<(delta%64)) == 0
}

func (w *ReplayWindow) accept(seq uint64) {
	if !w.initialized {
		w.initialized = true
		w.highest = seq
	} else if seq > w.highest {
		delta := seq - w.highest
		if delta >= 1024 {
			clear(w.bits[:])
		} else {
			words, shift := int(delta/64), uint(delta%64)
			for i := len(w.bits) - 1; i >= 0; i-- {
				j := i - words
				var v uint64
				if j >= 0 {
					v = w.bits[j] << shift
					if shift != 0 && j > 0 {
						v |= w.bits[j-1] >> (64 - shift)
					}
				}
				w.bits[i] = v
			}
		}
		w.highest = seq
	}
	delta := w.highest - seq
	w.bits[delta/64] |= uint64(1) << (delta % 64)
}

// TrafficDirection is owned by the session actor. The caller serializes its
// use, checks epoch lifetimes and performs membership/application admission.
// Only the AEAD itself may run without that serialization: Reserve and Check
// copy what it needs into a packetCipher, which touches no shared state.
type TrafficDirection struct {
	aead                 cipher.AEAD
	iv                   [12]byte
	epoch                EpochID
	source, destination  types.NodeID
	next, plaintextBytes uint64
	replay               ReplayWindow
}

func NewTrafficDirection(d Direction, epoch EpochID, source, dest types.NodeID) (*TrafficDirection, error) {
	if epoch == (EpochID{}) || source == dest {
		return nil, errData
	}
	aead, err := chacha20poly1305.New(d.Key[:])
	if err != nil {
		return nil, err
	}
	return &TrafficDirection{aead: aead, iv: d.IV, epoch: epoch, source: source, destination: dest}, nil
}

// packetCipher encrypts or decrypts one packet. It keeps working after its
// direction was discarded, so a result counts only after a check of the
// direction's owner (EpochSet.Accept, Manager.output).
type packetCipher struct {
	aead  cipher.AEAD
	nonce [12]byte
	aad   [dataHeaderSize + 64]byte // starts with the packet header
}

func (d *TrafficDirection) prepare(c *packetCipher, seq uint64) {
	c.aead, c.nonce = d.aead, d.iv
	binary.BigEndian.PutUint64(c.nonce[4:], binary.BigEndian.Uint64(c.nonce[4:])^seq)
	c.aad[0], c.aad[1] = version, dataType
	copy(c.aad[2:18], d.epoch[:])
	binary.BigEndian.PutUint64(c.aad[18:], seq)
	copy(c.aad[dataHeaderSize:], d.source[:])
	copy(c.aad[dataHeaderSize+32:], d.destination[:])
}

func (c *packetCipher) seal(plain []byte) []byte {
	out := make([]byte, dataHeaderSize, DataOverhead+len(plain))
	copy(out, c.aad[:])
	return c.aead.Seal(out, c.nonce[:], plain, c.aad[:])
}

func (c *packetCipher) open(packet []byte) ([]byte, error) {
	plain, err := c.aead.Open(nil, c.nonce[:], packet[dataHeaderSize:], c.aad[:])
	if err != nil {
		return nil, errData
	}
	return plain, nil
}

func (d *TrafficDirection) NeedsRekey() bool {
	return d.next >= softPackets || d.plaintextBytes >= softBytes
}
func (d *TrafficDirection) CanSeal(n int) bool {
	return d.aead != nil && n >= 0 && d.next < hardPackets && d.plaintextBytes < hardBytes && uint64(n) <= hardBytes-d.plaintextBytes
}

// Reserve consumes one sequence number and counts n plaintext bytes. The
// result must seal exactly one packet with a plaintext of that size.
func (d *TrafficDirection) Reserve(n, mtu int) (*packetCipher, error) {
	if n > mtu || !d.CanSeal(n) {
		return nil, errData
	}
	c := new(packetCipher)
	d.prepare(c, d.next)
	d.next++
	d.plaintextBytes += uint64(n)
	return c, nil
}

func (d *TrafficDirection) Seal(plain []byte, mtu int) ([]byte, error) {
	c, err := d.Reserve(len(plain), mtu)
	if err != nil {
		return nil, err
	}
	return c.seal(plain), nil
}

// opening is a received packet between Check and Accept.
type opening struct {
	packetCipher
	direction *TrafficDirection
	seq       uint64
}

// Check prepares the decryption of a well-formed packet that the replay window
// permits. It changes nothing.
func (d *TrafficDirection) Check(packet []byte, mtu int) (*opening, error) {
	if d.aead == nil || len(packet) < DataOverhead || len(packet)-DataOverhead > mtu ||
		packet[0] != version || packet[1] != dataType || EpochID(packet[2:18]) != d.epoch {
		return nil, errData
	}
	seq := binary.BigEndian.Uint64(packet[18:26])
	if seq >= hardPackets || !d.replay.permits(seq) {
		return nil, errData
	}
	o := &opening{direction: d, seq: seq}
	d.prepare(&o.packetCipher, seq)
	return o, nil
}

// accept marks an authenticated sequence number. It fails if the direction was
// discarded or the number was accepted or left the window since Check.
func (d *TrafficDirection) accept(seq uint64) bool {
	if d.aead == nil || !d.replay.permits(seq) {
		return false
	}
	d.replay.accept(seq)
	return true
}

func (d *TrafficDirection) Open(packet []byte, mtu int) ([]byte, error) {
	o, err := d.Check(packet, mtu)
	if err != nil {
		return nil, err
	}
	plain, err := o.open(packet)
	if err != nil || !d.accept(o.seq) {
		return nil, errData
	}
	return plain, nil
}

func (d *TrafficDirection) Discard() { *d = TrafficDirection{} }
