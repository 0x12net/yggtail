// Command yggtail is the single binary of a yggtail network: the node daemon
// ("run"), the commands that talk to a running node, the commands that
// prepare a machine ("join", "keygen", "dns restore", "trust reset") and the
// "net" commands of the admin machine. docs/usage.md is the user guide with
// every command and option; this comment only records what the guide leaves
// out.
//
// # Exit codes
//
// 0 is success, 1 a negative result of a check (a denied "acl check", a
// failed "net verify" or "config check", a manifest that does not validate,
// a node that rejected a published manifest), 2 a usage error and 3 a runtime
// error (I/O, an unreachable node). "net publish" adds 4 for a partial
// delivery (fewer members than --require, all by default) and 5 for a
// --wait that saw no public neighbor confirm the manifest; a destination
// whose pinned key is not in the manifest is a usage error. cliError
// carries the code; a plain error is 3. "config check" exits 3 for an unreadable file and 1 for an invalid one.
//
// # Where commands run
//
//   - "net" commands work in the admin working directory (--dir) and never
//     touch /var/lib/yggtail or /etc/yggtail. All but "net publish" are
//     offline. They edit network.hjson and admin.hjson as hjson.Node, so
//     comments and formatting of the user's files survive.
//   - status, peers, nodes, connect, acl show, acl check and "net publish
//     --local" are thin clients of the admin socket of a running node (see
//     the node package for the requests). The socket path is cfg.Admin or
//     /run/yggtail/<id>.sock; a call has a 5 s deadline and a 4 MiB
//     response limit. "acl check" fetches the manifest and evaluates it
//     locally, without nftables.
//   - join, keygen, dns restore, trust reset and config work on files only.
//     "trust reset" takes the instance lock, so it refuses to run next to a
//     live node.
//
// An instance is chosen by --id; without it the only directory under
// /var/lib/yggtail with a valid network id is used, and zero or several
// directories are an error (exit 3, but 2 in "config check").
//
// # Text output
//
// --json prints the admin response unchanged and is the format for scripts.
// Without it status, peers and nodes print HJSON without root braces, the
// format of the config and manifest files (display.go): known fields in the
// order of the command's shape, unknown ones sorted after them, so a field
// added to the admin API is never hidden. Null and empty-string fields are
// dropped, a null list prints as []. Text shows a public key as its
// fingerprint (fp), durations as 32ms or 30m24s and byte counts as 180 KiB;
// status lifts the node's own name, address, subnet and fp out of "self".
// The encoder escapes control
// characters, so strings from other members cannot drive the terminal.
//
// # join
//
// "join" builds the whole instance directory in a staging directory and
// renames it into place without replacing anything, so an interrupted join
// leaves nothing behind and a second join of the same network fails. The
// invite is trusted like a local file: its manifest is verified against the
// invite's own root keys, with no trust-on-first-use over the network. The
// config file is created from the template only if it does not exist, and
// with dns.system "off" if systemd-resolved is not found.
//
// yggtail never manages services: join prints the start commands for the
// detected init system (systemd, OpenRC, BusyBox init, else "yggtail run")
// and no command enables, starts, stops or removes a service. Leaving a
// network and replacing a node key also have no command; both are
// procedures in the user guide.
//
// # net invite and net publish
//
// "net invite" and "net publish" use network.signed only after checkSigned:
// it must verify against its own root keys and carry the network id of
// network.hjson, and network.hjson must have no unsigned edits unless --force
// is given. "net add-node" and "net remove-node" validate and sign like
// "net sign"; "net root add" and "net root remove" do not sign, because the
// admin picks the signing key (root rotation).
//
// "net publish" from the admin machine pushes to the members pinned in
// admin.hjson (or --to) in parallel (pushParallel), prints one verdict per
// destination and succeeds if any destination accepted or already had the
// manifest. With --local and --wait it polls the node's
// getManifestPropagation every 2 s for up to 60 s until a neighbor with a
// public endpoint announces the new serial; a timeout is a warning, not an
// error.
package main
