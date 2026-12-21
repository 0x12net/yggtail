// Package invite encodes the passphrase-encrypted invite files that let a
// node join a network (section 5.6).
//
// The key comes from scrypt over the passphrase and the plaintext is sealed
// with XChaCha20-Poly1305, with the KDF parameters in the additional data.
// The file size and the KDF parameters are bounded before any key is
// derived, so a received file costs at most 64 MiB of memory. Open accepts
// the content only when the manifest it carries is signed by one of its
// root IDs and names the node, so a joining node starts active and limits
// its links to members from the first start.
package invite
