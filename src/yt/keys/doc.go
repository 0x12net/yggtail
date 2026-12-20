// Package keys holds the ML-DSA-65 node and root identities of yggtail:
// generation, seed-only PKCS#8 PEM files, node and root IDs (the SHA-256 of
// the raw public key) and their fingerprints, and the identity suite core
// and ironwood use for link, routing and session proofs.
//
// Sign returns the error of the signer (a context over 255 bytes or a
// missing key) instead of an empty signature, so a caller never sends a
// proof that only fails at the peer. Ed25519 key files of the format before
// ML-DSA-65 are refused by ParseMLDSA65; the package keeps no Ed25519 API,
// and tests that need such a file build it themselves.
package keys
