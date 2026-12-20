#!/usr/bin/env python3
"""Unit tests of scripts/status.sh (run by scripts/check.sh)."""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

STATUS = Path(__file__).resolve().parent / "status.sh"


def git(repo, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.org",
               GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.org",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "-C", repo, *args], check=True, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


class Blocks(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.repo)
        r = self.repo
        git(r, "init", "-q", "-b", "yggtail")
        Path(r, "PLAN.md").write_text("# Plan\n\n## Current\n\nNo block is open.\n")
        Path(r, "DEFECTS.md").write_text("# Defects\n")
        git(r, "add", ".")
        git(r, "commit", "-qm", "init")
        # Blocks 2 and 10 land, block 11 stays open; version order puts 2 first.
        for n in (2, 10, 11):
            git(r, "switch", "-qc", f"block/{n}", "yggtail")
            Path(r, f"b{n}").write_text("x\n")
            git(r, "add", ".")
            git(r, "commit", "-qm", f"block {n}.1: task")
            git(r, "switch", "-q", "yggtail")
            if n != 11:
                git(r, "merge", "-q", "--squash", f"block/{n}")
                git(r, "commit", "-qm", f"block {n}: title")
        # The built binary in the root has the name of the main branch.
        Path(r, "yggtail").write_text("binary\n")

    def run_status(self):
        out = subprocess.run(["sh", str(STATUS)], cwd=self.repo, text=True,
                             capture_output=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out

    def test_binary_named_like_main_branch(self):
        out = self.run_status()
        self.assertEqual(out.stderr, "")
        lines = [line.split() for line in out.stdout.splitlines()
                 if "block/" in line]
        self.assertEqual([(l[0], l[1]) for l in lines],
                         [("block/2", "landed"), ("block/10", "landed"),
                          ("block/11", "open,")])


if __name__ == "__main__":
    unittest.main()
