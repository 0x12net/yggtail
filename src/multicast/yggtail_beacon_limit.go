package multicast

import (
	"crypto/ed25519"
	"errors"
	"strconv"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

// Beacon dial limits (section 6.4, section 15 item 134). A slot is kept per
// source address, zone, sender key and advertised port, so neither a
// stranger replaying a captured beacon from a member's address nor a stale
// or forged beacon with the member's key and a dead port takes the slot of
// the member's own beacon. A port per beacon multiplies nothing: a slot
// exists only after a dial was paid from the budget below, so the ports an
// attacker adds cost it the same budget as new keys do. The known-pair
// memory stays per source, zone and key, since a link does not depend on the
// advertised port, but it also stores the port of the beacon whose link came
// up and gates the reserve on it. All slots share one budget of dials, which
// bounds what beacons from spoofed sources can cost; half of it is reserved for pairs that once had
// an up link, so a flood of new pairs does not stop the redial of known
// members. There is no cap of keys per address: an attacker adds addresses
// at will, and such a cap would let replays from a member's address lock
// the member out again.
const (
	beaconSlotPeriod = 10 * time.Second
	beaconSlotLimit  = 4096 // tracked (source, zone, key, port) slots
	beaconKnownLimit = 1024 // remembered (source, zone, key) pairs with a link
	beaconKnownTTL   = time.Hour
	beaconDialBurst  = 32 // dials at once, per half of the budget
	beaconDialPeriod = 10 * time.Second / beaconDialBurst
)

// dialBucket is a token bucket of dials.
type dialBucket struct {
	credit time.Duration // refill time worth of dials, beaconDialPeriod each
	last   time.Time
}

func (b *dialBucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.credit = beaconDialBurst * beaconDialPeriod
	} else {
		b.credit = min(b.credit+now.Sub(b.last), beaconDialBurst*beaconDialPeriod)
	}
	b.last = now
	if b.credit < beaconDialPeriod {
		return false
	}
	b.credit -= beaconDialPeriod
	return true
}

func (b *dialBucket) refund() {
	b.credit = min(b.credit+beaconDialPeriod, beaconDialBurst*beaconDialPeriod)
}

// knownPair is a (source, zone, key) pair that once had an up link, with the
// advertised port of the beacon that led to it: only that port may use the
// reserve, so ports rotated by a sender that spoofs a known pair pay from the
// shared budget and cannot drain the reserve.
type knownPair struct {
	last time.Time
	port uint16
}

// beaconDials is owned by the multicast listen loop.
type beaconDials struct {
	slots   map[string]time.Time
	known   map[string]knownPair
	swept   time.Time
	shared  dialBucket
	reserve dialBucket // only for known pairs
}

// beaconDial is one admitted dial; it says which bucket paid for it.
type beaconDial struct {
	id       string // slot: pair and port
	pair     string // source, zone and key
	port     uint16
	reserved bool
}

func newBeaconDials() *beaconDials {
	return &beaconDials{slots: map[string]time.Time{}, known: map[string]knownPair{}}
}

func (d *beaconDials) sweep(now time.Time) {
	if now.Sub(d.swept) < beaconSlotPeriod {
		return
	}
	d.swept = now
	for id, last := range d.slots {
		if now.Sub(last) >= beaconSlotPeriod {
			delete(d.slots, id)
		}
	}
	for id, k := range d.known {
		if now.Sub(k.last) >= beaconKnownTTL {
			delete(d.known, id)
		}
	}
}

// admit reports whether a beacon from source (an address with its zone)
// with sender key may lead to a dial now. It takes a slot and one dial from
// the budget.
func (d *beaconDials) admit(now time.Time, source string, key ed25519.PublicKey, port uint16) (beaconDial, bool) {
	pair := source + "/" + string(key)
	id := pair + "/" + strconv.Itoa(int(port))
	dial := beaconDial{id: id, pair: pair, port: port}
	d.sweep(now)
	if _, ok := d.slots[id]; ok {
		return dial, false
	}
	if len(d.slots) >= beaconSlotLimit {
		return dial, false
	}
	switch k, known := d.known[pair]; {
	case d.shared.take(now):
	case known && k.port == port && d.reserve.take(now):
		dial.reserved = true
	default:
		return dial, false
	}
	d.slots[id] = now
	return dial, true
}

// linked records that the sender of dial has an up link from its source:
// the pair becomes known, and the dial it did not need is returned. The
// known port is the beacon's. A confirmed link (its remote port is the
// beacon's, so we dialed it) sets the port; an unconfirmed one (an inbound
// link shows the peer's ephemeral port) sets it only for a new pair and
// refreshes the entry only at the known port, so once a stale or replayed
// first beacon stops, the entry ages out within beaconKnownTTL. A sender that
// keeps replaying it from the member's address keeps the reserve on the dead
// port; the real port then pays from the shared budget (item 134).
func (d *beaconDials) linked(now time.Time, dial beaconDial, confirmed bool) {
	k, ok := d.known[dial.pair]
	if ok || len(d.known) < beaconKnownLimit {
		switch {
		case !ok || confirmed:
			k.port, k.last = dial.port, now
		case dial.port == k.port:
			k.last = now
		}
		d.known[dial.pair] = k
	}
	d.refund(dial)
}

// callFailed handles the error of CallPeer for an admitted dial: a dial or
// link already in progress is no refusal, so its slot stays (repeats of the
// beacon are dropped by it) and only the dial returns; any other error means
// the dial did not start and frees the slot.
func (d *beaconDials) callFailed(dial beaconDial, err error) {
	if errors.Is(err, core.ErrLinkAlreadyConfigured) {
		d.refund(dial)
	} else {
		d.failed(dial)
	}
}

// refund returns the dial to the bucket that paid for it.
func (d *beaconDials) refund(dial beaconDial) {
	if dial.reserved {
		d.reserve.refund()
	} else {
		d.shared.refund()
	}
}

// failed frees the slot of a dial that did not start (the dialer refused
// the URL), so the next beacon of the sender is tried at once, and returns
// the dial to the budget. A dial or link for the URL already in progress is
// no refusal: its slot stays, so repeats of the beacon are dropped by it.
func (d *beaconDials) failed(dial beaconDial) {
	delete(d.slots, dial.id)
	d.refund(dial)
}
