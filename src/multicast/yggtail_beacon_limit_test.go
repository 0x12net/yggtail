package multicast

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

func beaconKey(i int) ed25519.PublicKey {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	key[0], key[1], key[2] = byte(i), byte(i>>8), 1
	return key
}

func TestBeaconSlotsPerSourceAndKey(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	const source = "fe80::1%eth0"
	if _, ok := d.admit(now, source, beaconKey(1), 1000); !ok {
		t.Fatal("the first beacon got no slot")
	}
	if _, ok := d.admit(now, source, beaconKey(1), 1000); ok {
		t.Fatal("the same sender at the same source got a second slot within the period")
	}
	if _, ok := d.admit(now, source, beaconKey(2), 1000); !ok {
		t.Fatal("another key at the same source shares the first key's slot")
	}
	if _, ok := d.admit(now, "fe80::1%eth1", beaconKey(1), 1000); !ok {
		t.Fatal("the same address on another interface shares the slot")
	}
	if _, ok := d.admit(now.Add(beaconSlotPeriod), source, beaconKey(1), 1000); !ok {
		t.Fatal("the slot did not expire after the period")
	}
}

// Replays with other keys from a member's address take no slot of the
// member's own beacon, however many there are (D-13).
func TestBeaconReplaysKeepMemberSlot(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	for i := range 8 {
		d.admit(now, "fe80::1%eth0", beaconKey(100+i), 1000)
	}
	if _, ok := d.admit(now, "fe80::1%eth0", beaconKey(1), 1000); !ok {
		t.Fatal("replays from the member's address took the member's slot")
	}
}

func TestBeaconSlotTableIsBounded(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	for i := range 2 * beaconSlotLimit {
		d.shared.credit = beaconDialBurst * beaconDialPeriod
		d.admit(now, fmt.Sprintf("fe80::%x%%eth0", i), beaconKey(i), 1000)
	}
	if len(d.slots) != beaconSlotLimit {
		t.Fatalf("the table holds %d slots", len(d.slots))
	}
	if _, ok := d.admit(now.Add(beaconSlotPeriod), "fe80::1%eth1", beaconKey(1), 1000); !ok {
		t.Fatal("expired slots were not swept")
	}
}

func TestBeaconDialBudgetIsShared(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	dials := 0
	for i := range 4 * beaconDialBurst {
		if _, ok := d.admit(now, fmt.Sprintf("fe80::%x%%eth0", i), beaconKey(i), 1000); ok {
			dials++
		}
	}
	if dials != beaconDialBurst {
		t.Fatalf("%d dials at once, want %d", dials, beaconDialBurst)
	}
	// A refused sender keeps no slot, so its next beacon is tried again.
	later := now.Add(beaconDialPeriod)
	if _, ok := d.admit(later, "fe80::ffff%eth0", beaconKey(4000), 1000); !ok {
		t.Fatal("a sender was not dialed once credit returned")
	}
	if _, ok := d.admit(later, "fe80::fffe%eth0", beaconKey(4001), 1000); ok {
		t.Fatal("credit beyond the refill")
	}
	// The budget refills to its burst, not beyond.
	much := later.Add(time.Hour)
	dials = 0
	for i := range 2 * beaconDialBurst {
		if _, ok := d.admit(much, fmt.Sprintf("fe80::1:%x%%eth0", i), beaconKey(i), 1000); ok {
			dials++
		}
	}
	if dials != beaconDialBurst {
		t.Fatalf("the budget refilled to %d dials, want %d", dials, beaconDialBurst)
	}
}

// A flood of beacons from new (source, key) pairs takes the shared budget
// but not the reserve of pairs that once had a link, so a known member that
// lost its link is still redialed.
func TestBeaconFloodKeepsKnownPairs(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	const member = "fe80::1%eth0"
	dial, ok := d.admit(now, member, beaconKey(1), 1000)
	if !ok {
		t.Fatal("the member's first beacon was refused")
	}
	d.linked(now, dial, true) // a later beacon found the member linked
	for i := range 10 * beaconDialBurst {
		d.admit(now, fmt.Sprintf("fe80::f:%x%%eth0", i), beaconKey(100+i), 1000)
	}
	if _, ok := d.admit(now, "fe80::2%eth0", beaconKey(2), 1000); ok {
		t.Fatal("the flood left shared credit")
	}
	// The member's link dropped; its next beacon comes after the slot period.
	next := now.Add(beaconSlotPeriod)
	for i := range 10 * beaconDialBurst {
		d.admit(next, fmt.Sprintf("fe80::e:%x%%eth0", i), beaconKey(10000+i), 1000)
	}
	if dial, ok := d.admit(next, member, beaconKey(1), 1000); !ok || !dial.reserved {
		t.Fatal("the flood kept a known member from being redialed")
	}
	// A linked sender returns the dial to the bucket that paid for it.
	before := d.reserve.credit
	d.linked(next, beaconDial{pair: member + "/" + string(beaconKey(1)), port: 1000, reserved: true}, true)
	if d.reserve.credit != before+beaconDialPeriod {
		t.Fatal("the reserved dial was not refunded")
	}
}

func TestBeaconKnownPairsAreBounded(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	for i := range beaconKnownLimit + 10 {
		d.linked(now, beaconDial{pair: fmt.Sprint(i)}, true)
	}
	if len(d.known) != beaconKnownLimit {
		t.Fatalf("%d known pairs", len(d.known))
	}
	d.sweep(now.Add(beaconKnownTTL))
	if len(d.known) != 0 {
		t.Fatalf("%d known pairs outlived their TTL", len(d.known))
	}
}

// A stale beacon of a member (its key, a dead port) takes the slot of that
// port only (D-18), and ports added per beacon spend the shared budget like
// new keys: they are no amplification.
func TestBeaconPortsAreSeparateSlotsOnTheSameBudget(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	const member = "fe80::1%eth0"
	if _, ok := d.admit(now, member, beaconKey(1), 1111); !ok {
		t.Fatal("the stale beacon got no slot")
	}
	if _, ok := d.admit(now, member, beaconKey(1), 1111); ok {
		t.Fatal("the stale beacon took a second slot")
	}
	if _, ok := d.admit(now, member, beaconKey(1), 2222); !ok {
		t.Fatal("the stale port holds the slot of the real port")
	}
	dials := 0
	for port := range 100 * beaconDialBurst {
		if _, ok := d.admit(now, member, beaconKey(1), uint16(3000+port)); ok {
			dials++
		}
	}
	if dials >= beaconDialBurst || len(d.slots) > beaconDialBurst {
		t.Fatalf("%d dials, %d slots from one pair: ports multiply the budget", dials, len(d.slots))
	}
}

// A dial the dialer refused frees its slot and returns its dial.
func TestBeaconFailedDialFreesSlot(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	dial, ok := d.admit(now, "fe80::1%eth0", beaconKey(1), 1000)
	if !ok {
		t.Fatal("no slot")
	}
	d.failed(dial)
	if len(d.slots) != 0 || d.shared.credit != beaconDialBurst*beaconDialPeriod {
		t.Fatalf("slots %d credit %v after a failed dial", len(d.slots), d.shared.credit)
	}
	if _, ok := d.admit(now, "fe80::1%eth0", beaconKey(1), 1000); !ok {
		t.Fatal("the next beacon was not tried")
	}
}

// Ports rotated by a sender that spoofs a known pair do not drain the
// reserve: only the port that brought the link up may use it, a second known
// pair keeps its own, and a stale beacon seen while the link is up does not
// replace the known port.
func TestBeaconRotatingPortsDoNotDrainReserve(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	const a, b = "fe80::1%eth0", "fe80::2%eth0"
	for i, src := range []string{a, b} {
		dial, ok := d.admit(now, src, beaconKey(i), 1000)
		if !ok {
			t.Fatal("no first dial")
		}
		d.linked(now, dial, true)
	}
	// A stale beacon while the link is up does not take over the known port.
	stale, ok := d.admit(now, a, beaconKey(0), 5555)
	if !ok {
		t.Fatal("no slot for the stale beacon")
	}
	d.linked(now, stale, false)
	if d.known[a+"/"+string(beaconKey(0))].port != 1000 {
		t.Fatal("a stale beacon replaced the known port")
	}
	next := now.Add(beaconSlotPeriod)
	d.shared.credit = 0
	d.shared.last = next
	reserved := 0
	for port := range 100 {
		if dial, ok := d.admit(next, a, beaconKey(0), uint16(2000+port)); ok && dial.reserved {
			reserved++
		}
	}
	if reserved != 0 {
		t.Fatalf("%d reserved dials for rotated ports", reserved)
	}
	if dial, ok := d.admit(next, a, beaconKey(0), 1000); !ok || !dial.reserved {
		t.Fatal("the known port of the pair got no reserve")
	}
	if dial, ok := d.admit(next, b, beaconKey(1), 1000); !ok || !dial.reserved {
		t.Fatal("a second known pair lost the reserve")
	}
}

// An inbound link never confirms a port, so a stale first beacon sets the
// known port; only that port refreshes the entry. Once the stale beacon
// stops, the member's real beacons (an unconfirmed link each) let the entry
// age out and then record the real port.
func TestBeaconStaleKnownPortAgesOut(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	const member = "fe80::1%eth0"
	pair := member + "/" + string(beaconKey(1))
	stale, _ := d.admit(now, member, beaconKey(1), 5555)
	d.linked(now, stale, false) // inbound link, first beacon stale
	for at := now.Add(3 * time.Minute); at.Before(now.Add(beaconKnownTTL + 30*time.Minute)); at = at.Add(3 * time.Minute) {
		if real, ok := d.admit(at, member, beaconKey(1), 1000); ok {
			d.linked(at, real, false) // the real beacon sees the link up
		}
	}
	if got := d.known[pair].port; got != 1000 {
		t.Fatalf("known port %d after the stale beacon stopped for longer than the TTL", got)
	}
	next := now.Add(beaconKnownTTL + 30*time.Minute + time.Minute)
	d.shared.credit = 0
	d.shared.last = next
	if dial, ok := d.admit(next, member, beaconKey(1), 1000); !ok || !dial.reserved {
		t.Fatal("the real port never reached the reserve")
	}
}

// callFailed keeps the slot of a dial that is already in progress and frees
// the slot of one that did not start.
func TestBeaconCallFailed(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		keep bool
	}{
		{"already configured", core.ErrLinkAlreadyConfigured, true},
		{"wrapped", fmt.Errorf("dial: %w", core.ErrLinkAlreadyConfigured), true},
		{"other", errors.New("bad url"), false},
	} {
		d := newBeaconDials()
		now := time.Unix(1000, 0)
		dial, ok := d.admit(now, "fe80::1%eth0", beaconKey(1), 1000)
		if !ok {
			t.Fatal("no slot")
		}
		d.callFailed(dial, c.err)
		if _, held := d.slots[dial.id]; held != c.keep {
			t.Errorf("%s: slot kept=%v, want %v", c.name, held, c.keep)
		}
		if d.shared.credit != beaconDialBurst*beaconDialPeriod {
			t.Errorf("%s: credit %v not returned", c.name, d.shared.credit)
		}
	}
}
