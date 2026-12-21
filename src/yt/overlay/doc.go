// Package overlay keeps the overlay address ranges out of the underlay: the
// prefixes of every yggtail network on this machine and 200::/7, the range of
// the public Yggdrasil network. A link over another overlay would loop through
// itself or leave the closed network, so these addresses are never dialed,
// advertised or used as nameservers (section 15, item 106).
package overlay
