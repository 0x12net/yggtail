// Package endpoints collects a node's own transport addresses and signs and
// verifies the endpoint records that members exchange by gossip (sections
// 5.4 and 6.3).
//
// A record is a signed envelope with exactly one signature, by the node it
// describes. Its sequence is max(previous + 1, Unix milliseconds) and is
// saved when the record is issued, so a restarted node never reissues an
// older sequence and a stale record never replaces a newer one. Addresses a
// link must not go to (loopback, link-local, multicast, the overlay ranges of
// package overlay) are dropped from received records instead of rejecting
// the whole record. Size limits come from package wirelimits.
package endpoints
