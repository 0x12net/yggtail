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
package manifest
