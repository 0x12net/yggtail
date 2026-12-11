package network

import (
	"time"
	"unique"

	"github.com/Arceliar/phony"

	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
)

const linkKeyLimit = 1024

// Each peer actor owns its decoder. Handles share immutable public keys
// across links and let the runtime reclaim them after the last link closes.
type proofReader struct {
	suite types.IdentitySuite
	keys  map[publicKey]unique.Handle[string]
}

func (r *proofReader) chop(out *signature, data *[]byte, signer publicKey) bool {
	n := r.suite.InlineKeySize()
	if n == 0 {
		return chopProof(out, data, r.suite)
	}
	if len(*data) == 0 {
		return false
	}
	form, rest := (*data)[0], (*data)[1:]
	var key string
	switch form {
	case 0:
		if len(rest) < n {
			return false
		}
		id, ok := r.suite.ID(rest[:n])
		if !ok || publicKey(id) != signer {
			return false
		}
		key = string(rest[:n])
		rest = rest[n:]
		if r.keys == nil {
			r.keys = make(map[publicKey]unique.Handle[string])
		}
		if _, ok := r.keys[signer]; !ok && len(r.keys) < linkKeyLimit {
			r.keys[signer] = unique.Make(key)
		}
	case 1:
		handle, ok := r.keys[signer]
		if !ok {
			return false
		}
		key = handle.Value()
	default:
		return false
	}
	size := r.suite.SignatureSize()
	if len(rest) < size {
		return false
	}
	*out = signature(key + string(rest[:size]))
	*data = rest[size:]
	return true
}

// The writer encodes copies because one announcement can be queued on many links.
type linkKeyWrite struct {
	ids   [2]publicKey
	count int
}

func (w *peerWriter) linkPacket(data wireEncodeable) (wireEncodeable, linkKeyWrite) {
	var pending linkKeyWrite
	n := w.peer.peers.core.crypto.identity.Suite().InlineKeySize()
	if n == 0 {
		return data, pending
	}
	proof := func(id publicKey, sig signature) signature {
		if _, ok := w.sentKeys[id]; ok || (pending.count != 0 && pending.ids[0] == id) {
			return "\x01" + sig[n:]
		}
		if len(w.sentKeys)+pending.count < linkKeyLimit {
			pending.ids[pending.count] = id
			pending.count++
		}
		return "\x00" + sig
	}
	switch v := data.(type) {
	case *routerSigRes:
		m := *v
		m.psig = proof(w.peer.peers.core.crypto.publicKey, m.psig)
		return &m, pending
	case *routerAnnounce:
		m := *v
		m.psig = proof(m.parent, m.psig)
		m.sig = proof(m.key, m.sig)
		return &m, pending
	case *pathNotify:
		m := *v
		m.info.sig = proof(m.source, m.info.sig)
		return &m, pending
	}
	return data, pending
}

func (w *peerWriter) commitKeys(pending linkKeyWrite) {
	if pending.count == 0 {
		return
	}
	if w.sentKeys == nil {
		w.sentKeys = make(map[publicKey]struct{})
	}
	for _, id := range pending.ids[:pending.count] {
		w.sentKeys[id] = struct{}{}
	}
}

// Decode signed frames on the peer actor. Wait for budget on the reader
// goroutine so queued writes and link monitoring can still make progress.
func (p *peer) receiveFrame(bs []byte) error {
	if len(bs) == 0 {
		return types.ErrEmptyMessage
	}
	kind := wirePacketType(bs[0])
	if !p.routingSizeOK(kind, len(bs)-1) {
		return types.ErrOversizedMessage
	}
	var err error
	var apply func() error
	var waiting bool
	dispatch := func() {
		if apply == nil {
			err = p._handlePacket(bs)
			return
		}
		p.monitor.recv(kind)
		err = apply()
	}
	phony.Block(p, func() {
		switch kind {
		case wireProtoSigRes, wireProtoAnnounce, wireProtoPathNotify:
			apply, err = p.prepareProofFrame(kind, bs[1:])
			if err != nil {
				return
			}
		}
		waiting = p.routingWork != nil && !p.routingWork.allowTreeWork(time.Now(), kind)
		if !waiting {
			dispatch()
		}
	})
	if waiting {
		p.waitTreeWork(kind)
		phony.Block(p, dispatch)
	}
	return err
}

func (p *peer) prepareProofFrame(kind wirePacketType, body []byte) (func() error, error) {
	p.proofs.suite = p.peers.core.crypto.identity.Suite()
	switch kind {
	case wireProtoSigRes:
		var m routerSigRes
		return func() error { return p._handleSigRes(&m) }, m.decode(body, &p.proofs, p.key)
	case wireProtoAnnounce:
		var m routerAnnounce
		return func() error { return p._handleAnnounce(&m) }, m.decode(body, &p.proofs)
	default:
		var m pathNotify
		return func() error { return p._handlePathNotify(&m) }, m.decode(body, &p.proofs)
	}
}
