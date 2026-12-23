package ipv6rwc

import (
	"crypto/ed25519"
	"sync"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
)

const maxSenders = 256 // a manifest lists at most 250 nodes

// senderMemo remembers the address and subnet derived from the keys of recent
// senders, so that readPC does not hash the sender's ID for every packet. It
// memoizes a pure function of the key and grants nothing: readPC asks the
// source filter first for each packet, and no destination is ever looked up
// here (section 13 item 21). The entries are shared and must not be changed.
type senderMemo struct {
	mutex sync.Mutex
	infos map[keyArray]*keyInfo
}

func (s *senderMemo) info(key ed25519.PublicKey) *keyInfo {
	var id keyArray
	copy(id[:], key)
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if info := s.infos[id]; info != nil {
		return info
	}
	if s.infos == nil || len(s.infos) >= maxSenders {
		s.infos = make(map[keyArray]*keyInfo)
	}
	info := &keyInfo{key: id, address: *address.AddrForKey(id[:]), subnet: *address.SubnetForKey(id[:])}
	s.infos[id] = info
	return info
}
