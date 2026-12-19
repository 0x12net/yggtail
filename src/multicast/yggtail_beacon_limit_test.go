package multicast

import (
	"crypto/ed25519"
	"fmt"
	"testing"
	"time"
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
	if _, ok := d.admit(now, source, beaconKey(1)); !ok {
		t.Fatal("the first beacon got no slot")
	}
	if _, ok := d.admit(now, source, beaconKey(1)); ok {
		t.Fatal("the same sender at the same source got a second slot within the period")
	}
	if _, ok := d.admit(now, source, beaconKey(2)); !ok {
		t.Fatal("another key at the same source shares the first key's slot")
	}
	if _, ok := d.admit(now, "fe80::1%eth1", beaconKey(1)); !ok {
		t.Fatal("the same address on another interface shares the slot")
	}
	if _, ok := d.admit(now.Add(beaconSlotPeriod), source, beaconKey(1)); !ok {
		t.Fatal("the slot did not expire after the period")
	}
}

// Replays with other keys from a member's address take no slot of the
// member's own beacon, however many there are (D-13).
func TestBeaconReplaysKeepMemberSlot(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	for i := range 8 {
		d.admit(now, "fe80::1%eth0", beaconKey(100+i))
	}
	if _, ok := d.admit(now, "fe80::1%eth0", beaconKey(1)); !ok {
		t.Fatal("replays from the member's address took the member's slot")
	}
}

func TestBeaconSlotTableIsBounded(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	for i := range 2 * beaconSlotLimit {
		d.shared.credit = beaconDialBurst * beaconDialPeriod
		d.admit(now, fmt.Sprintf("fe80::%x%%eth0", i), beaconKey(i))
	}
	if len(d.slots) != beaconSlotLimit {
		t.Fatalf("the table holds %d slots", len(d.slots))
	}
	if _, ok := d.admit(now.Add(beaconSlotPeriod), "fe80::1%eth1", beaconKey(1)); !ok {
		t.Fatal("expired slots were not swept")
	}
}

func TestBeaconDialBudgetIsShared(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	dials := 0
	for i := range 4 * beaconDialBurst {
		if _, ok := d.admit(now, fmt.Sprintf("fe80::%x%%eth0", i), beaconKey(i)); ok {
			dials++
		}
	}
	if dials != beaconDialBurst {
		t.Fatalf("%d dials at once, want %d", dials, beaconDialBurst)
	}
	// A refused sender keeps no slot, so its next beacon is tried again.
	later := now.Add(beaconDialPeriod)
	if _, ok := d.admit(later, "fe80::ffff%eth0", beaconKey(4000)); !ok {
		t.Fatal("a sender was not dialed once credit returned")
	}
	if _, ok := d.admit(later, "fe80::fffe%eth0", beaconKey(4001)); ok {
		t.Fatal("credit beyond the refill")
	}
	// The budget refills to its burst, not beyond.
	much := later.Add(time.Hour)
	dials = 0
	for i := range 2 * beaconDialBurst {
		if _, ok := d.admit(much, fmt.Sprintf("fe80::1:%x%%eth0", i), beaconKey(i)); ok {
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
	dial, ok := d.admit(now, member, beaconKey(1))
	if !ok {
		t.Fatal("the member's first beacon was refused")
	}
	d.linked(now, dial) // a later beacon found the member linked
	for i := range 10 * beaconDialBurst {
		d.admit(now, fmt.Sprintf("fe80::f:%x%%eth0", i), beaconKey(100+i))
	}
	if _, ok := d.admit(now, "fe80::2%eth0", beaconKey(2)); ok {
		t.Fatal("the flood left shared credit")
	}
	// The member's link dropped; its next beacon comes after the slot period.
	next := now.Add(beaconSlotPeriod)
	for i := range 10 * beaconDialBurst {
		d.admit(next, fmt.Sprintf("fe80::e:%x%%eth0", i), beaconKey(10000+i))
	}
	if dial, ok := d.admit(next, member, beaconKey(1)); !ok || !dial.reserved {
		t.Fatal("the flood kept a known member from being redialed")
	}
	// A linked sender returns the dial to the bucket that paid for it.
	before := d.reserve.credit
	d.linked(next, beaconDial{id: member + "/" + string(beaconKey(1)), reserved: true})
	if d.reserve.credit != before+beaconDialPeriod {
		t.Fatal("the reserved dial was not refunded")
	}
}

func TestBeaconKnownPairsAreBounded(t *testing.T) {
	d := newBeaconDials()
	now := time.Unix(1000, 0)
	for i := range beaconKnownLimit + 10 {
		d.linked(now, beaconDial{id: fmt.Sprint(i)})
	}
	if len(d.known) != beaconKnownLimit {
		t.Fatalf("%d known pairs", len(d.known))
	}
	d.sweep(now.Add(beaconKnownTTL))
	if len(d.known) != 0 {
		t.Fatalf("%d known pairs outlived their TTL", len(d.known))
	}
}
