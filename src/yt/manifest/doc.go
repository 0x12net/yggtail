// Package manifest defines and validates the signed network membership
// document (section 5) and its envelope.
//
// An envelope is checked by signature before its payload is parsed
// (Verify, VerifyLocal, package trust): validation includes quadratic
// overlap checks, so an envelope no trusted root signed must cost no more
// than one signature check. Envelope.Header reads what is needed before
// that: root_keys for VerifyLocal (a local file is trusted like an invite,
// section 15 item 108) and the id and serial that label a missed rotation.
// It takes exact key names only, like parsePayload, which drops
// case-insensitive aliases that encoding/json would otherwise accept.
package manifest
