// Package wirelimits defines shared serialized-size limits for manifest
// gossip, manifest push and encrypted invites.
package wirelimits

const (
	MaxManifestPayload = 40 * 1024
	MaxSignatures      = 8
	MaxBootstrap       = 8
	MaxBootstrapURI    = 270
	MaxEndpoints       = 16

	// A node name is one DNS label. IDs and seeds are lowercase hexadecimal
	// strings, and do not require JSON escaping.
	nodeNameSize         = 63
	networkIDSize        = 6
	identityHexSize      = 64
	seedHexSize          = 64
	mlDSA65PublicKeySize = 1952
	mlDSA65SignatureSize = 3309

	// StdEncoding.EncodedLen(n) == 4 * ((n + 2) / 3), also a constant
	// expression. Include every field name, quote, bracket and comma.
	envelopeJSON  = len(`{"v":2,"payload":"","sigs":[]}`)
	signatureJSON = len(`{"key":"","pub":"","sig":""}`)
	signatureSize = signatureJSON + identityHexSize +
		4*((mlDSA65PublicKeySize+2)/3) + 4*((mlDSA65SignatureSize+2)/3)
	MaxManifestEnvelope = envelopeJSON + 4*((MaxManifestPayload+2)/3) +
		MaxSignatures*signatureSize + MaxSignatures - 1

	// A valid endpoint URI contains only unescaped ASCII host/port
	// characters. Include the longest NAT type, maximum sequence and
	// optional punch flag, sixteen longest URIs, one inline key and proof.
	endpointJSON    = len(`{"v":2,"id":"","key":"","seq":18446744073709551615,"endpoints":[],"nat":"symmetric","punch":true}`)
	endpointPayload = endpointJSON + networkIDSize + identityHexSize +
		MaxEndpoints*(2+MaxBootstrapURI) + MaxEndpoints - 1
	MaxEndpointRecord = envelopeJSON + 4*((endpointPayload+2)/3) + signatureSize

	// Invite plaintext carries the entire envelope as one base64 field.
	// Each URI byte can cost up to six JSON bytes (e.g. & -> \u0026).
	inviteJSON      = len(`{"v":3,"id":"","name":"","root_keys":[],"bootstrap":[],"manifest":"","key":""}`)
	invitePlaintext = inviteJSON + networkIDSize + nodeNameSize + seedHexSize +
		MaxSignatures*(2+identityHexSize) + MaxSignatures - 1 +
		MaxBootstrap*(2+6*MaxBootstrapURI) + MaxBootstrap - 1 +
		4*((MaxManifestEnvelope+2)/3)

	// The invite plaintext is encrypted with XChaCha20-Poly1305, and the
	// ciphertext, salt and nonce are separate outer base64 fields. The file
	// has one final newline. KDF parameters have fixed serialized widths.
	inviteFileJSON   = len(`{"v":3,"kdf":{"alg":"scrypt","log2n":18,"r":8,"p":1},"salt":"","nonce":"","ct":""}`)
	inviteCiphertext = invitePlaintext + 16 // authentication tag
	MaxInviteFile    = inviteFileJSON + 4*((16+2)/3) + 4*((24+2)/3) +
		4*((inviteCiphertext+2)/3) + 1
)
