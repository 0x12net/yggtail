#!/usr/bin/env python3
"""Unit tests of scripts/lint.py (run by scripts/check.sh)."""
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("lint", HERE / "lint.py")
lint = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lint)

BASE = """module m

go 1.27.0

require (
	github.com/a/a v1.0.0
	github.com/b/b v1.0.0 // indirect
)

require github.com/c/c v1.0.0
"""
SPEC = """## 3.2. x

`github.com/z/z`

## 3.3. Allowed new dependencies

| Package | Purpose |
| --- | --- |
| `github.com/miekg/dns` | DNS |

Already in go.mod: `github.com/b/b` (was indirect), `golang.org/x/crypto`.

## 3.4. New packages

`github.com/not/listed`
"""


class Dependencies(unittest.TestCase):
    def test_direct_requires(self):
        self.assertEqual(lint.direct_requires(BASE), {"github.com/a/a", "github.com/c/c"})

    def test_allowed_modules_only_section_33(self):
        allowed = lint.allowed_modules(SPEC)
        self.assertEqual(allowed, {"github.com/miekg/dns", "github.com/b/b", "golang.org/x/crypto"})

    def test_unlisted_dependency_fails(self):
        new = BASE + "\nrequire github.com/evil/pkg v1.0.0\n"
        problems = lint.check_dependencies(BASE, new, SPEC)
        self.assertEqual(len(problems), 1)
        self.assertIn("github.com/evil/pkg", problems[0])

    def test_listed_and_promoted_dependencies_pass(self):
        new = BASE.replace("github.com/b/b v1.0.0 // indirect", "github.com/b/b v1.0.0")
        new += "\nrequire github.com/miekg/dns v1.1.0\n"
        self.assertEqual(lint.check_dependencies(BASE, new, SPEC), [])

    def test_unchanged_passes(self):
        self.assertEqual(lint.check_dependencies(BASE, BASE, ""), [])


class DockerGo(unittest.TestCase):
    def test_match(self):
        df = "FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:ab AS builder\n"
        self.assertEqual(lint.check_docker_go(df, BASE), [])

    def test_mismatch(self):
        df = "FROM golang:1.26-alpine AS builder\n"
        self.assertEqual(len(lint.check_docker_go(df, BASE)), 1)

    def test_floating_tag(self):
        self.assertEqual(len(lint.check_docker_go("FROM golang:alpine\n", BASE)), 1)


class MissingBase(unittest.TestCase):
    def test_fails_without_base_ref(self):
        """A clone without develop must fail, not pass silently."""
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null"}
            run = lambda *a: subprocess.run(["git", "-C", d, *a], check=True, env=env, capture_output=True)
            run("init", "-q", "-b", "side")
            run("-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "--allow-empty", "-m", "x")
            (Path(d) / "a.txt").write_text("x\n")
            run("add", "a.txt")
            r = subprocess.run(
                [sys.executable, "-I", str(HERE / "lint.py")], cwd=d, env=env,
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 1)
            self.assertIn("no upstream base ref", r.stderr)


if __name__ == "__main__":
    unittest.main()
