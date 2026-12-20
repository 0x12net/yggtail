#!/usr/bin/env python3
"""Unit tests of scripts/benches.py (run by scripts/check.sh)."""
import importlib.util
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location(
    "benches", Path(__file__).resolve().parent / "benches.py")
benches = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benches)


class Plan(unittest.TestCase):
    def test_docs_only_need_nothing(self):
        self.assertEqual(benches.plan(["docs/usage.md", "PLAN.md"]), [])

    def test_dns_names_scenario_and_container(self):
        self.assertEqual(benches.plan(["src/yt/dns/server.go"]), [
            "test/netns/docker.sh -test.run '^(TestDNSAndACL)$'",
            "test/resolved/run.sh"])

    def test_node_needs_whole_netns(self):
        lines = benches.plan(["src/yt/acl/policy.go", "src/yt/node/node.go"])
        self.assertEqual(lines[0], "test/netns/docker.sh")

    def test_scenarios_merge_and_benches_deduplicate(self):
        lines = benches.plan(["contrib/deb/generate.sh", "cmd/yggtail/main.go",
                              "contrib/openrc/yggtail"])
        self.assertEqual(lines, ["test/netns/docker.sh",
                                 "test/upgrade/run.sh old.deb new.deb",
                                 "test/init/run.sh"])

    def test_every_scenario_exists(self):
        root = Path(__file__).resolve().parents[1]
        text = "".join(p.read_text() for p in (root / "test/netns").glob("*.go"))
        for _, names, _ in benches.DOMAINS:
            for name in names:
                if name != "*":
                    self.assertIn(f"func {name}(", text, name)


class Changed(unittest.TestCase):
    def setUp(self):
        import os
        import subprocess
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)
        os.chdir(self.tmp.name)

        def run(*args):
            subprocess.run(args, check=True, capture_output=True)
        run("git", "init", "-q", "-b", "yggtail")
        run("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit",
            "-q", "--allow-empty", "-m", "base")
        run("git", "switch", "-q", "-c", "block/1")
        Path("yggtail").write_text("built binary\n")
        Path("src/yt/dns").mkdir(parents=True)
        Path("src/yt/dns/server.go").write_text("package dns\n")
        run("git", "add", "src")
        run("git", "-c", "user.name=t", "-c", "user.email=t@t", "commit",
            "-q", "-m", "change")

    def test_binary_named_like_the_branch(self):
        self.assertEqual(benches.changed(["yggtail"]), ["src/yt/dns/server.go"])
        self.assertEqual(benches.changed([]), ["src/yt/dns/server.go"])

    def test_bad_base_fails(self):
        with self.assertRaises(SystemExit):
            benches.changed(["no-such-ref"])


if __name__ == "__main__":
    unittest.main(verbosity=0)
