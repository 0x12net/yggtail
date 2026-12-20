#!/usr/bin/env python3
"""List the heavy benches that the changed files call for; run nothing.

Usage: scripts/benches.py [--cached | <base-ref>]

Without arguments the changes are those since the merge base with the main
branch `yggtail`; `--cached` takes the staged changes (the pre-commit hook on
`yggtail`). The benches are slow or need Docker and the network, so neither
CI nor the git hooks run them: this list is the reminder. `scripts/check.sh
--full` runs the whole netns bench when everything is wanted.
"""

import subprocess
import sys

# Path prefix -> (netns scenarios, other benches). A scenario name "*" means
# the whole netns bench. Longer prefixes are listed before shorter ones only
# for reading; every matching prefix counts.
ACL = ["TestACLRevocation", "TestACLInterfaceBinding", "TestACLForwardSpoof", "TestDNSAndACL",
       "TestMeshPrefixPinned", "TestACLExamplesOnWire"]
LINKS = ["TestBlindLAN", "TestEndpointDiscovery", "TestNATTraversal", "TestFailoverSessions"]
MANIFEST = ["TestManifestNetwork", "TestManifestPush", "TestLargeManifestTransfer",
            "TestTreeRootMembershipCatchup"]
ROUTING = ["TestFailoverSessions", "TestHybridReceiverRestart", "TestImpairedRoute",
           "TestPolicyWithSymmetricNATAndRelayLoss", "TestUpstreamMesh",
           "TestTreeRootMembershipCatchup"]
FUZZ = "scripts/fuzz.sh"

DOMAINS = [
    ("src/yt/acl/", ACL, []),
    ("src/yt/dns/", ["TestDNSAndACL"], ["test/resolved/run.sh"]),
    ("src/yt/natt/", ["TestNATTraversal", "TestEndpointDiscovery"], ["test/router/run.sh"]),
    ("src/yt/linkmgr/", LINKS, []),
    ("src/yt/endpoints/", LINKS, [FUZZ]),
    ("src/yt/beacon/", ["TestBlindLAN"], [FUZZ]),
    ("src/multicast/", ["TestBlindLAN"], []),
    ("src/yt/manifest/", MANIFEST, [FUZZ]),
    ("src/yt/trust/", MANIFEST, []),
    ("src/yt/invite/", ["TestManifestNetwork"], [FUZZ]),
    ("src/yt/keys/", MANIFEST + ROUTING, []),
    ("src/yt/overlay/", ROUTING, []),
    ("src/ironwood/", ROUTING, [FUZZ]),
    ("src/ipv6rwc/", ROUTING + ACL, []),
    ("src/core/", ROUTING + LINKS, [FUZZ, "test/proxy/run.sh"]),
    ("src/tun/", ["TestTunRecovery"], []),
    ("src/yt/node/", ["*"], [FUZZ]),
    ("src/yt/config/", ["*"], []),
    ("cmd/yggtail/", ["*"], ["test/init/run.sh"]),
    ("test/netns/", ["*"], []),
    ("contrib/systemd/", [], ["test/init/run.sh", "test/resolved/run.sh"]),
    ("contrib/openrc/", [], ["test/init/run.sh"]),
    ("contrib/busybox-init/", [], ["test/init/run.sh"]),
    ("contrib/deb/", [], ["test/upgrade/run.sh old.deb new.deb", "test/init/run.sh"]),
    ("contrib/apk/", [], ["YGGTAIL_APK=<apk> test/init/run.sh openrc"]),
    ("Dockerfile", [], ["docker build ."]),
    ("go.mod", ["*"], ["govulncheck ./..."]),
    ("go.sum", [], ["govulncheck ./..."]),
]
# A bench's own directory calls for the bench.
for bench in ("init", "resolved", "proxy", "router", "upgrade"):
    run = "test/upgrade/run.sh old.deb new.deb" if bench == "upgrade" else f"test/{bench}/run.sh"
    DOMAINS.append((f"test/{bench}/", [], [run]))


def git(*args):
    r = subprocess.run(["git", *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def changed(argv):
    if argv[:1] == ["--cached"]:
        out = git("diff", "--cached", "--name-only")
    else:
        base = argv[0] if argv else git("merge-base", "HEAD", "yggtail", "--")
        if base is None:
            sys.exit("benches: no base ref (pass one, e.g. yggtail)")
        # `--` ends the revisions: the built binary in the root is named like
        # the main branch.
        out = git("diff", "--name-only", base, "--")
    if out is None:
        sys.exit("benches: git diff failed")
    return [p for p in out.splitlines() if p]


def plan(paths):
    scenarios, benches = set(), []
    for path in paths:
        if path.endswith(".md"):
            continue
        for prefix, names, others in DOMAINS:
            if path == prefix or path.startswith(prefix):
                scenarios.update(names)
                benches.extend(b for b in others if b not in benches)
    lines = []
    if "*" in scenarios:
        lines.append("test/netns/docker.sh")
    elif scenarios:
        lines.append("test/netns/docker.sh -test.run '^(" + "|".join(sorted(scenarios)) + ")$'")
    lines.extend(benches)
    return lines


def main(argv):
    lines = plan(changed(argv))
    if not lines:
        print("benches: none needed for these changes")
        return 0
    print("benches: the changes call for these (not run automatically):")
    for line in lines:
        print("  " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
