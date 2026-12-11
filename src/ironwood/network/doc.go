// Package network routes packets between Ironwood node identities.
// On authenticated hash-ID links, ordered per-direction tables let routing
// proofs refer to previously transmitted public keys. Verification uses the
// complete key and the message's original signing context.
//
// yggtail: routing signatures bind hash-based node IDs to their public keys.
package network
