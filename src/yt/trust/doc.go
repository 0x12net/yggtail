// Package trust keeps an instance's trusted root keys and its last accepted
// manifest, and decides whether a new manifest envelope replaces it.
//
// # State on disk
//
// One file lives in the state directory: trust.json ([State]: network id, the
// ML-DSA-65 root IDs trusted now, the rollback floor and the accepted
// envelope as received), format in section 5.5. trust.json is never created
// from network input: [Initialize]
// writes it once, from an invite at join or from trust reset, and publishes it
// with link(2) so two concurrent initializers cannot overwrite each other.
// There is no trust on first use (section 2, item 4).
//
// # Acceptance
//
// [Store.Accept] takes an envelope only if a currently trusted root key signed
// it, its network id equals trust.json's and its serial is above the accepted
// one (section 13, item 2). The accepted manifest's root_keys then replace the
// trusted set entirely, so a rotation is two manifests: one signed by the old
// key that lists old and new, then one signed by the new key alone. The admin
// procedure is in docs/usage.md. Signatures are checked before the payload is
// parsed. Unknown root IDs are skipped; an envelope without a valid trusted
// signature is never validated, and a pushed one is not read at all. For a
// member's missed-rotation diagnostic only its network ID and serial are read and the reported untrusted signer
// fingerprints are verified once per rejected envelope.
//
// [Store.AcceptPushed] applies the same rules to an envelope from the push
// protocol (section 6.7). Its sender is not a member, so its rejection never
// records a missed rotation, and an envelope that is merely not newer stays
// out of the rejected cache. An unknown-signer envelope seen only
// by push is judged again when a member relays it, so the push path cannot
// suppress a missed rotation record.
//
// # Rollback floor
//
// The serial alone in the stored envelope would make the floor 0 whenever
// it does not decode, and an old envelope signed by a trusted root (from a
// removed member, by push or gossip) would be accepted again. So every
// commit also writes the accepted serial and the SHA-256 of its signed
// payload, and acceptance requires a serial above both the loaded manifest's
// and the floor's. Any envelope of the floor's payload with a signature of a
// currently trusted root is accepted again while the loaded manifest is
// older: it restores an ignored manifest. The floor is keyed on the payload,
// not the envelope, because an envelope is malleable: anyone can append a
// well-formed entry of an unknown signer, and a variant taken first would
// make the original bytes a rollback and, after damage, the only way back
// (D-20). The payload carries root_keys, id and serial, so an equal payload
// is the same policy. While the manifest is loaded, another envelope of its
// payload returns [ErrAlreadyAccepted]: no write, no rejected-cache entry,
// and the stored envelope stays as it was. Nodes holding different envelopes
// of one serial need not converge on bytes: gossip fetches only a higher
// serial than its own (package node), so they never request each other's
// variant. Only trust reset lowers the floor (section 15, item 50): it
// writes none, or the serial and payload hash of the manifest it installs.
// An absent floor reads as 0. A version 4 trust.json, whose floor hashed
// the envelope, is refused by [Open] with a pointer to trust reset rather
// than opened without a floor.
//
// # Rejected cache
//
// Rejected envelopes are remembered by hash (bounded, 24 h, memory only) so
// gossip does not fetch and verify the same bytes again (section 6.2). Entries
// rejected for an unknown signer are dropped whenever a manifest is accepted:
// after a rotation they may verify, and a rotation still missed must be
// fetched again to be recorded again.
//
// # Missed rotation
//
// A node that slept through the first manifest of a rotation rejects the second
// one and stays on the old manifest. [Store.Missed] keeps such an envelope
// (serial, signer fingerprints, relaying member, time) so status can tell the
// admin to run trust reset. Only a member of the current manifest can raise
// the record, and never over the push protocol, so a stranger cannot prompt
// an admin into resetting trust. A member can still relay an envelope signed
// by a key of its own with any serial, so the record keeps the lowest serial
// seen (a forged 2^64-1 cannot hide a genuine one) and is cleared by any
// accepted manifest, not only by one reaching the recorded serial (which a
// forged serial would make unreachable). A member that forges a serial below
// the genuine one still shows its own record; that is within invariant 24,
// which trusts members with this diagnostic. The record lives in memory
// (section 15, items 56, 80).
//
// # Writes
//
// A commit replaces trust.json in one atomic write, so a crash leaves either
// the old or the new roots, floor and manifest, never a mix (section 15, item
// 120). A failed write changes nothing in memory, and for writeBackoff no
// commit of that serial or a lower one writes again: every offer of the
// envelope would otherwise repeat the write and its sync. A newer envelope
// still writes, so an older one that failed cannot hold the node back. [Open] parses the stored envelope without
// re-verifying its signatures (section 15, item 55): the node verified it
// when it was accepted, and its signer may have rotated out since. A stored
// manifest that fails parsing, carries a foreign id or whose payload does not
// match the floor's hash is ignored and reported by [Store.Ignored]; the node then
// starts without one, still bound by the floor.
package trust
