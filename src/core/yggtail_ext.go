package core

import (
	"crypto/ed25519"
	"time"
)

// yggtail: ext handlers run in a fixed pool; a full queue drops messages.
const (
	extWorkers   = 8
	extQueueSize = 256
)

// ExtFilter admits ext messages by sender and subtype before any per-sender
// state is created. Without it, KeyFilter decides as for an outbound link.
type ExtFilter func(key ed25519.PublicKey, subtype byte) bool

func (ExtFilter) isSetupOption() {}

// timestamps for a sliding one-second per-sender budget.
type extWindow struct {
	times [50]time.Time
	next  int
}

type extMessage struct {
	handler func(ed25519.PublicKey, byte, []byte)
	key     keyArray
	data    []byte
}

// SetExtHandler registers the ext receiver and starts the worker pool; nil
// stops the pool after the queued messages are handled.
func (c *Core) SetExtHandler(f func(ed25519.PublicKey, byte, []byte)) {
	p := &c.proto
	p.extMu.Lock()
	defer p.extMu.Unlock()
	p.extHandler = f
	switch {
	case f != nil && p.extQueue == nil:
		p.extQueue = make(chan extMessage, extQueueSize)
		for range extWorkers {
			go extWorker(p.extQueue)
		}
	case f == nil && p.extQueue != nil:
		close(p.extQueue)
		p.extQueue = nil
	}
}

func extWorker(queue <-chan extMessage) {
	for m := range queue {
		m.handler(m.key[:], m.data[0], m.data[1:])
	}
}

func (p *protoHandler) allowExt(key keyArray, subtype byte) bool {
	if p.extFilter != nil {
		return p.extFilter(key[:], subtype)
	}
	if p.core != nil {
		if f := p.core.keyFilter.Load(); f != nil {
			return (*f)(key[:], false)
		}
	}
	return true
}

// The node-level handler still applies current membership, pending and
// revocation rules; this filter only keeps non-members away from shared state.
func (p *protoHandler) receiveExt(key keyArray, data []byte) {
	if len(data) == 0 || len(data)-1 > MaxExtBodySize || !p.allowExt(key, data[0]) {
		return
	}
	p.extMu.Lock()
	defer p.extMu.Unlock()
	if p.extHandler == nil {
		return
	}
	now := time.Now()
	if p.extRates == nil {
		p.extRates = make(map[keyArray]*extWindow)
	}
	if now.Sub(p.extSweep) >= time.Second {
		for k, w := range p.extRates {
			last := w.times[(w.next+len(w.times)-1)%len(w.times)]
			if now.Sub(last) >= time.Second {
				delete(p.extRates, k)
			}
		}
		p.extSweep = now
	}
	w := p.extRates[key]
	if w == nil {
		w = new(extWindow)
		p.extRates[key] = w
	}
	if now.Sub(w.times[w.next]) < time.Second {
		return
	}
	w.times[w.next] = now
	w.next = (w.next + 1) % len(w.times)
	select {
	case p.extQueue <- extMessage{p.extHandler, key, data}:
	default:
	}
}
