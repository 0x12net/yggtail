// Package config loads the local settings of one yggtail instance
// (/etc/yggtail/<id>/config.hjson) and owns the commented templates that
// users see.
//
// Everything the node needs from the machine's owner is here; everything the
// whole network shares (names, ACL, network.nameservers) is in the signed
// manifest, and the network id and root keys are in trust.json. Yggdrasil
// options that make no sense in a closed network (Peers, InterfacePeers,
// AllowedPublicKeys, GroupPassword, PrivateKey, NodeInfo, multicast
// passwords) do not exist here, and neither do proxies.
//
// # Loading
//
// A missing file is the same as {}, and a missing key takes its value from
// Default. Parse is strict, because a silently ignored typo in a firewall or
// DNS setting is worse than a node that does not start:
//   - unknown keys, at any depth, are an error; keys are case-sensitive
//     (encoding/json alone would accept any spelling);
//   - null, a duplicate key, a list with a non-string element or an object
//     where a scalar is expected are errors;
//   - the file is validated after the defaults are merged in (see validate).
//
// Validation rules that are not obvious from the key names:
//   - tun.name is at most 15 characters of A-Za-z0-9_.-, and not "." or "..";
//     the kernel would expand "%d" and the nft table must name exactly the
//     interface the kernel creates;
//   - tun.mtu is 1280..65535 (the IPv6 minimum, and the upstream maximum for
//     Linux);
//   - dns.listen is "auto" or "auto:<port>": the address is always the node's
//     own, only the port is configurable;
//   - listen and advertise entries are quic:// or tls:// URIs with a port, or
//     shorthands (see ValidateEndpoint). A shorthand in listen must be an IP
//     address, while advertise also takes a DNS name;
//   - multicast.exclude and multicast.include are path.Match globs.
//
// What the values mean for the running node is documented where they are
// used: dns.* in the dns and node packages, listen and advertise in node,
// firewall in acl.
//
// # Templates
//
// default.hjson is the commented template (Template, embedded with go:embed)
// and the only copy of the user-facing documentation of every key. It is used
// by "yggtail config default", written by "yggtail join" when the instance
// has no config file yet (join replaces dns.system "resolved" by "off" on
// machines without systemd-resolved, so that line must stay literally
// 'system: "resolved"') and installed by the deb and apk packages as
// /usr/share/doc/yggtail/config.example.hjson.
//
// TestTemplate keeps the template and the code from drifting apart: the
// template must parse, and the result must equal Default. A new key without
// a line in the template, or a different default, fails the test.
//
// Style of the template: the commented values are the defaults; a comment is
// always on its own line above the key, never at the end of a line, because
// in HJSON a trailing comment after an unquoted string becomes part of the
// value.
//
// admin.hjson is the template of the admin working directory's own settings
// file (AdminTemplate, written by "yggtail net init"). It is not part of the
// manifest or of the instance config.
package config
