// Package manifest defines and validates the signed network membership
// document (section 5) and its envelope. Root manifests and node-signed
// endpoint records use version 2 ML-DSA-65 envelopes in distinct contexts.
// Manifest payload version 3 contains typed root IDs and digest node IDs.
//
// An envelope is checked by signature before its payload is parsed
// (Verify, VerifyLocal, package trust). Only signatures claiming a trusted
// root ID are checked, and each public key must hash to that ID.
// Envelope.Header reads exact root keys for VerifyLocal and the id and
// serial that label a possible missed rotation.
//
// Envelopes are stored and gossiped verbatim, so ParseEnvelope accepts only
// the compact encoding the signer wrote, with well-formed signature entries
// (section 5.2): a relay cannot inflate or vary the bytes. Entries of
// unknown signers stay allowed, since a rotation carries roots a node does
// not trust yet. A payload key repeated at any depth is refused, so Header,
// the unknown-field check and the struct decoder read the same values.
package manifest
