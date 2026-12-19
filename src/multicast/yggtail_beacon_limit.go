package multicast

import (
	"crypto/ed25519"
	"time"
)

// Beacon dial limits (section 6.4, section 15 item 134). A slot is kept per
// source address, zone and sender key, so a stranger replaying a captured
// beacon from a member's address takes no slot of the member's own beacon.
// All slots share one budget of dials, which bounds what beacons from
// spoofed sources can cost; half of it is reserved for pairs that once had
// an up link, so a flood of new pairs does not stop the redial of known
// members. There is no cap of keys per address: an attacker adds addresses
// at will, and such a cap would let replays from a member's address lock
// the member out again.
const (
	beaconSlotPeriod = 10 * time.Second
	beaconSlotLimit  = 4096 // tracked (source, zone, key) slots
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

// beaconDials is owned by the multicast listen loop.
type beaconDials struct {
	slots   map[string]time.Time
	known   map[string]time.Time
	swept   time.Time
	shared  dialBucket
	reserve dialBucket // only for known pairs
}

// beaconDial is one admitted dial; it says which bucket paid for it.
type beaconDial struct {
	id       string
	reserved bool
}

func newBeaconDials() *beaconDials {
	return &beaconDials{slots: map[string]time.Time{}, known: map[string]time.Time{}}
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
	for id, last := range d.known {
		if now.Sub(last) >= beaconKnownTTL {
			delete(d.known, id)
		}
	}
}

// admit reports whether a beacon from source (an address with its zone)
// with sender key may lead to a dial now. It takes a slot and one dial from
// the budget.
func (d *beaconDials) admit(now time.Time, source string, key ed25519.PublicKey) (beaconDial, bool) {
	id := source + "/" + string(key)
	dial := beaconDial{id: id}
	d.sweep(now)
	if _, ok := d.slots[id]; ok {
		return dial, false
	}
	if len(d.slots) >= beaconSlotLimit {
		return dial, false
	}
	switch _, known := d.known[id]; {
	case d.shared.take(now):
	case known && d.reserve.take(now):
		dial.reserved = true
	default:
		return dial, false
	}
	d.slots[id] = now
	return dial, true
}

// linked records that the sender of dial has an up link from its source:
// the pair becomes known, and the dial it did not need is returned.
func (d *beaconDials) linked(now time.Time, dial beaconDial) {
	if _, ok := d.known[dial.id]; ok || len(d.known) < beaconKnownLimit {
		d.known[dial.id] = now
	}
	if dial.reserved {
		d.reserve.refund()
	} else {
		d.shared.refund()
	}
}
