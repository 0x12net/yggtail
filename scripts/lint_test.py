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


class MainSubject(unittest.TestCase):
    def test_block_release_merge(self):
        for subject in ("block 27: title", "release v1.0.0: changelog", "Merge branch 'x'"):
            self.assertEqual(lint.check_main_subject(subject, ["src/x.go"]), [], subject)

    def test_docs_only_markdown(self):
        files = ["docs/usage.md", "docs/spec/README.md", "IDEAS.md"]
        self.assertEqual(lint.check_main_subject("docs: fix a typo", files), [])

    def test_docs_with_other_files_fails(self):
        for files in (["docs/usage.md", "src/yt/node/doc.go"], ["CHANGELOG.md"], []):
            self.assertEqual(len(lint.check_main_subject("docs: x", files)), 1, files)

    def test_other_kinds_fail(self):
        for subject in ("fix: x", "block 27.1: task", "plan: specify block 28"):
            self.assertEqual(len(lint.check_main_subject(subject, ["docs/usage.md"])), 1, subject)


class Wrap(unittest.TestCase):
    def test_long_prose_fails(self):
        text = "word " * 20 + "\n"
        self.assertEqual(len(lint.check_wrap("docs/usage.md", text)), 1)

    def test_tables_headings_code_and_other_files_pass(self):
        long = "word " * 20
        text = f"| {long} |\n# {long}\n```\n{long}\n```\n"
        self.assertEqual(lint.check_wrap("docs/usage.md", text), [])
        self.assertEqual(lint.check_wrap("README.md", long), [])

    def test_unbreakable_word_passes(self):
        text = "   - `" + "x" * 90 + "` and more\n"
        self.assertEqual(lint.check_wrap("docs/spec/11-core-changes.md", text), [])
        span = "   `a " + "y " * 45 + "` tail\n"
        self.assertEqual(lint.check_wrap("docs/spec/06-protocols.md", span), [])


class Packages(unittest.TestCase):
    SPEC = "## 3.3.\n| `src/yt/old` | wrong section |\n## 3.4. New packages\n| `src/yt/keys` | keys |\n| `src/yt/acl` | acl |\n"
    FILES = {"src/yt/keys/doc.go", "src/yt/keys/keys.go", "src/yt/acl/doc.go",
             "src/yt/acl/acl.go", "src/yt/acl/testdata/x.nft"}

    def test_complete(self):
        self.assertEqual(lint.check_packages(self.FILES, self.SPEC), [])

    def test_missing_doc_go(self):
        problems = lint.check_packages(self.FILES - {"src/yt/acl/doc.go"}, self.SPEC)
        self.assertEqual(len(problems), 1)
        self.assertIn("src/yt/acl: no doc.go", problems[0])

    def test_missing_row(self):
        files = self.FILES | {"src/yt/dns/doc.go", "src/yt/dns/dns.go"}
        problems = lint.check_packages(files, self.SPEC)
        self.assertEqual(problems, ["docs/spec/03-fork.md: section 3.4 has no row for src/yt/dns"])

    def test_row_without_package(self):
        files = {f for f in self.FILES if not f.startswith("src/yt/acl/")}
        problems = lint.check_packages(files, self.SPEC)
        self.assertEqual(problems, ["docs/spec/03-fork.md: section 3.4 lists src/yt/acl, which has no Go files"])

    def test_test_files_alone_are_no_package(self):
        files = self.FILES | {"src/yt/fixtures/x_test.go"}
        self.assertEqual(lint.check_packages(files, self.SPEC), [])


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
