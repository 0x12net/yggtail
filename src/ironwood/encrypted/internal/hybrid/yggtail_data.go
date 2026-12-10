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

func (d *TrafficDirection) nonce(seq uint64) [12]byte {
	nonce := d.iv
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(nonce[4:])^seq)
	return nonce
}

func (d *TrafficDirection) aad(header []byte) []byte {
	out := make([]byte, 0, dataHeaderSize+64)
	out = append(out, header...)
	out = append(out, d.source[:]...)
	return append(out, d.destination[:]...)
}

func (d *TrafficDirection) NeedsRekey() bool {
	return d.next >= softPackets || d.plaintextBytes >= softBytes
}
func (d *TrafficDirection) CanSeal(n int) bool {
	return d.aead != nil && n >= 0 && d.next < hardPackets && d.plaintextBytes < hardBytes && uint64(n) <= hardBytes-d.plaintextBytes
}

func (d *TrafficDirection) Seal(plain []byte, mtu int) ([]byte, error) {
	if len(plain) > mtu || !d.CanSeal(len(plain)) {
		return nil, errData
	}
	header := make([]byte, dataHeaderSize, dataHeaderSize+len(plain)+16)
	header[0], header[1] = version, dataType
	copy(header[2:18], d.epoch[:])
	binary.BigEndian.PutUint64(header[18:], d.next)
	nonce := d.nonce(d.next)
	d.next++
	d.plaintextBytes += uint64(len(plain))
	return d.aead.Seal(header, nonce[:], plain, d.aad(header)), nil
}

func (d *TrafficDirection) Open(packet []byte, mtu int) ([]byte, error) {
	if d.aead == nil || len(packet) < DataOverhead || len(packet)-DataOverhead > mtu ||
		packet[0] != version || packet[1] != dataType || EpochID(packet[2:18]) != d.epoch {
		return nil, errData
	}
	seq := binary.BigEndian.Uint64(packet[18:26])
	if seq >= hardPackets || !d.replay.permits(seq) {
		return nil, errData
	}
	nonce := d.nonce(seq)
	plain, err := d.aead.Open(nil, nonce[:], packet[dataHeaderSize:], d.aad(packet[:dataHeaderSize]))
	if err != nil {
		return nil, errData
	}
	d.replay.accept(seq)
	return plain, nil
}

func (d *TrafficDirection) Discard() { *d = TrafficDirection{} }
