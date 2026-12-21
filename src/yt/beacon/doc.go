// Package beacon encrypts the multicast advertisements of a yggtail node so
// that only holders of a trusted root ID of the network can read them
// (section 6.4).
//
// A beacon key is derived per trusted root from the root ID and the network
// ID, and a node sends one beacon per root, so a root rotation keeps old and
// new members finding each other on the LAN. The plaintext carries the port
// of the link-local TLS listener and the sender's node ID; a receiver dials
// only a member other than itself (a pending node without a manifest dials
// any sender) and pins the sender's key, so the beacon is a hint and the
// authenticated link handshake decides. Former members still
// know the root IDs and can read beacons, an accepted limitation. The
// package plugs into upstream multicast through its BeaconCodec option;
// dial slots and budgets live there.
package beacon
