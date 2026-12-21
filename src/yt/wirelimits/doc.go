// Package wirelimits holds the serialized size limits of manifest
// envelopes, endpoint records and invite files, shared by manifest gossip,
// manifest push, endpoint gossip and invites (sections 5.2, 5.4, 5.6).
//
// Each limit is a constant expression built from the largest valid value of
// every field, so readers reject oversized input before decoding it, and a
// format change that grows a field changes the limit with it. The tests
// build the largest valid objects and check that they fit exactly.
package wirelimits
