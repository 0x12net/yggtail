// Package ext names the subtypes of yggtail ext messages and their body limit
// (section 6.1): manifest gossip, endpoint records, observed addresses and
// hole punching.
//
// The codec and the worker pool live in core (section 11, item 3) and the
// handlers in package node; this package holds only the shared constants, so
// both sides agree on them without importing each other. IsManifest marks
// the subtypes a pending node still processes.
package ext
