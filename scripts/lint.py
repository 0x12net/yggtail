#!/usr/bin/env python3
"""Fast repository hygiene lint for yggtail (no compilation, under a second).

Usage:
    scripts/lint.py                 lint every tracked file
    scripts/lint.py FILE...         lint the given files
    scripts/lint.py --message FILE  lint a commit message

Checks:
    * English only: no Cyrillic text (string literals in _test.go files
      are allowed: tests feed non-ASCII input on purpose);
    * no secrets in the tree: *.key, *.invite, *.signed files;
    * upstream files changed by the fork carry a `// yggtail:` marker
      (docs/spec/03-fork.md, section 3.2); new logic belongs in src/yt or
      yggtail_*.go files;
    * direct requirements of go.mod that the upstream merge base does not
      have are listed in docs/spec/03-fork.md, section 3.3;
    * the Go release of the Docker builder image matches go.mod;
    * prose in docs/*.md is wrapped at 80 columns (tables, headings and
      code blocks excepted);
    * every src/yt package has a doc.go and a row in section 3.4 of
      docs/spec/03-fork.md, and every row names a package;
    * a missing upstream base ref is an error (CI fetches origin/develop);
    * commit messages, English, subject by branch:
        main branch `yggtail`: `block N: ...` (squashed block), `docs: ...`
        (only Markdown files other than CHANGELOG.md), `release <tag>: ...`
        (changelog for a tag) or `Merge ...` (upstream sync);
        `block/N`: `block N.M: ...` (one task) or `<kind>: ...`;
        any other branch (worker worktrees): `block N.M: ...` or `<kind>: ...`.
"""
import hashlib
from functools import cache
from pathlib import Path
import os
import re
import subprocess
import sys

CYRILLIC = re.compile("[\u0400-\u052f\u1c80-\u1c8f\u2de0-\u2dff\ua640-\ua69f]")
GO_STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|`[^`]*`')
SKIP = {"LICENSE", "CHANGELOG.md"}
SECRET = re.compile(r"(^|/)(root\.key|[^/]+\.(key|invite|signed))$")
UPSTREAM = (
    "src/core/", "src/ipv6rwc/", "src/multicast/", "src/address/",
    "src/tun/", "src/admin/", "src/config/", "src/version/",
    "cmd/yggdrasil/", "cmd/yggdrasilctl/", "cmd/genkeys/", "contrib/mobile/",
)
MAIN = "yggtail"
KINDS = "plan|docs|test|fix|build|ci|refactor|deps|agents"
MAIN_SUBJECT = re.compile(r"^block \d+: \S|^release \S+: \S|^Merge ")
DOCS_SUBJECT = re.compile(r"^docs: \S")
TASK_SUBJECT = re.compile(r"^block (\d+)\.\d+[a-z]?: \S|^(" + KINDS + r"): \S|^Revert ")


def git(*args):
    r = subprocess.run(["git", *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def upstream_base():
    """Merge base with the upstream mirror branch, or None."""
    for ref in ("develop", "upstream/develop", "origin/develop"):
        base = git("merge-base", "HEAD", ref)
        if base:
            return base
    return None


def direct_requires(gomod):
    """Module paths of the requirements without `// indirect`."""
    mods, in_block = set(), False
    for line in gomod.splitlines():
        line = line.strip()
        if line == "require (":
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if in_block:
            body = line
        elif line.startswith("require "):
            body = line[len("require "):].strip()
        else:
            continue
        if not body or "// indirect" in body:
            continue
        mods.add(body.split()[0])
    return mods


def allowed_modules(spec):
    """Module paths named in section 3.3 of docs/spec/03-fork.md."""
    m = re.search(r"^## 3\.3\..*?(?=^## )", spec, re.S | re.M)
    if not m:
        return set()
    return set(re.findall(r"`([\w.-]+\.[\w.-]+/[\w./-]+)`", m.group(0)))


def check_dependencies(base_gomod, gomod, spec):
    new = direct_requires(gomod) - direct_requires(base_gomod)
    allowed = allowed_modules(spec)
    return [
        f"go.mod: direct requirement {mod} is not in the upstream base and not "
        "listed in docs/spec/03-fork.md section 3.3 (the owner decides new dependencies)"
        for mod in sorted(new - allowed)
    ]


def check_packages(files, spec):
    """Every src/yt package has a doc.go and a row in spec section 3.4, and
    every row names a package that exists."""
    packages = {f.split("/")[2] for f in files
                if re.fullmatch(r"src/yt/[^/]+/[^/]+\.go", f) and not f.endswith("_test.go")}
    table = spec.partition("## 3.4.")[2]
    rows = set(re.findall(r"^\| `src/yt/([^`/]+)` \|", table, re.M))
    problems = [f"src/yt/{p}: no doc.go (purpose and design of the package)"
                for p in sorted(packages) if f"src/yt/{p}/doc.go" not in files]
    problems += [f"docs/spec/03-fork.md: section 3.4 has no row for src/yt/{p}"
                 for p in sorted(packages - rows)]
    problems += [f"docs/spec/03-fork.md: section 3.4 lists src/yt/{p}, which has no Go files"
                 for p in sorted(rows - packages)]
    return problems


def check_docker_go(dockerfile, gomod):
    """The builder image of the Dockerfile carries the Go release of go.mod."""
    want = re.search(r"^go (\d+\.\d+)", gomod, re.M)
    have = re.search(r"^FROM\b.*\bgolang:(\d+\.\d+)", dockerfile, re.M)
    if not want or not have:
        return ["Dockerfile: builder must be `golang:<go.mod release>-...`"]
    if want.group(1) != have.group(1):
        return [f"Dockerfile: builder Go {have.group(1)} differs from go.mod {want.group(1)}"]
    return []


DOC_WIDTH = 80
DOC_KEEP = re.compile(r"^\s*(\||#)")
DOC_WORD = re.compile(r"(?:`[^`]*`|[^\s`]|`)+")  # a code span is one word
DOC_PREFIX = re.compile(r"^\s*(?:(?:[-*+]|\d+[.)])\s+)?")


def check_wrap(rel, text):
    """Prose in docs/ is wrapped at 80 columns: a longer line outside tables,
    headings and code blocks is an error unless its first word after the
    indent and list marker (a code span counts as one word) is already
    too long to wrap."""
    if not (rel.startswith("docs/") and rel.endswith(".md")):
        return []
    problems, fenced = [], False
    for n, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*(```|~~~)", line):
            fenced = not fenced
            continue
        if fenced or len(line) <= DOC_WIDTH or DOC_KEEP.match(line):
            continue
        start = DOC_PREFIX.match(line).end()
        words = DOC_WORD.findall(line[start:])
        if len(words) > 1 and start + len(words[0]) <= DOC_WIDTH:
            problems.append(f"{rel}:{n}: line of {len(line)} characters (wrap prose at {DOC_WIDTH})")
    return problems


def check_text(rel, text):
    problems = []
    is_test = rel.endswith("_test.go")
    for n, line in enumerate(text.splitlines(), 1):
        probe = GO_STRING.sub('""', line) if is_test else line
        if CYRILLIC.search(probe):
            problems.append(f"{rel}:{n}: non-English text (English only)")
    return problems


@cache
def ironwood_baseline():
    manifest = Path(__file__).resolve().parents[1] / "src/ironwood/upstream.sha256"
    return {path: digest for digest, path in
            (line.split("  ", 1) for line in manifest.read_text().splitlines())}


def check_upstream(rel, text, base):
    if rel.startswith("src/ironwood/") and rel.endswith(".go"):
        if rel.endswith("_test.go") or os.path.basename(rel).startswith("yggtail_"):
            return []
        if hashlib.sha256(text.encode()).hexdigest() == ironwood_baseline().get(rel):
            return []
        return [] if "// yggtail:" in text else [f"{rel}: missing // yggtail: marker"]

    if not rel.startswith(UPSTREAM) or not rel.endswith(".go"):
        return []
    name = os.path.basename(rel)
    if name.endswith("_test.go") or name.startswith("yggtail_"):
        return []
    if base is None:
        return []
    old = git("show", f"{base}:{rel}")
    if old is not None and old == text.rstrip("\n"):
        return []
    if "// yggtail:" in text:
        return []
    what = "new upstream-package file" if old is None else "changed upstream file"
    return [
        f"{rel}: {what} without a `// yggtail: <reason>` marker; put logic in "
        "src/yt or a yggtail_*.go file and list the change in docs/spec/11-core-changes.md"
    ]


def lint_file(root, rel, base):
    if rel in SKIP:
        return []
    if SECRET.search(rel):
        return [f"{rel}: key, invite or signed manifest file must never be in the tree"]
    path = os.path.join(root, rel)
    try:
        with open(path, "rb") as f:
            data = f.read()
    except (FileNotFoundError, IsADirectoryError):
        return []
    if b"\0" in data[:8192]:
        return []
    text = data.decode("utf-8", errors="replace")
    return check_text(rel, text) + check_wrap(rel, text) + check_upstream(rel, text, base)


def lint_repository(root, base):
    """Checks of the tree as a whole (not of single files)."""
    def read(rel):
        try:
            return Path(root, rel).read_text()
        except OSError:
            return None
    gomod, spec = read("go.mod"), read("docs/spec/03-fork.md")
    problems = []
    if gomod is not None and spec is not None:
        problems += check_dependencies(git("show", f"{base}:go.mod") or "", gomod, spec)
    if spec is not None:
        problems += check_packages(set((git("-C", root, "ls-files", "src/yt") or "").split()), spec)
    dockerfile = read("Dockerfile")
    if gomod is not None and dockerfile is not None:
        problems += check_docker_go(dockerfile, gomod)
    return problems


def docs_only(files):
    """A documentation-only change: Markdown files other than the changelog."""
    return bool(files) and all(f.endswith(".md") and f != "CHANGELOG.md" for f in files)


def check_main_subject(subject, staged):
    """Subjects on the main branch; `docs: ...` only for a docs-only change."""
    if MAIN_SUBJECT.search(subject):
        return []
    if DOCS_SUBJECT.search(subject):
        if docs_only(staged):
            return []
        return [
            "commit message: a `docs:` commit on `yggtail` may change only "
            "Markdown files (not CHANGELOG.md); other changes go through a block"
        ]
    return [
        f"commit message: `{MAIN}` takes only squashed blocks "
        "(`block N: <title>`), `docs: ...` for Markdown-only changes, "
        "`release <tag>: ...` and upstream merges; work on `block/<N>`"
    ]


def lint_message(path):
    with open(path, encoding="utf-8") as f:
        lines = [l for l in f.read().splitlines() if not l.startswith("#")]
    while lines and not lines[0].strip():
        lines.pop(0)
    problems = []
    if not lines:
        return ["commit message: empty"]
    branch = git("symbolic-ref", "--short", "-q", "HEAD") or ""
    subject = lines[0]
    if branch == MAIN:
        staged = (git("diff", "--cached", "--name-only") or "").split()
        problems += check_main_subject(subject, staged)
    else:
        m = TASK_SUBJECT.search(subject)
        own = re.fullmatch(r"block/(\d+)", branch)
        if not m:
            problems.append(
                "commit message: subject must be `block N.M: <summary>` or "
                f"one of {KINDS} followed by `: `"
            )
        elif own and m.group(1) and m.group(1) != own.group(1):
            problems.append(
                f"commit message: task of block {m.group(1)} on branch {branch}"
            )
    for n, line in enumerate(lines, 1):
        if CYRILLIC.search(line):
            problems.append(f"commit message:{n}: non-English text")
    return problems


def main(argv):
    root = git("rev-parse", "--show-toplevel") or os.getcwd()
    if argv[:1] == ["--message"]:
        problems = lint_message(argv[1])
    else:
        base = upstream_base()
        if base is None:
            print(
                "lint: no upstream base ref (develop, upstream/develop or "
                "origin/develop); fetch it: git fetch origin +develop:refs/remotes/origin/develop",
                file=sys.stderr,
            )
            return 1
        if argv:
            rels = [os.path.relpath(os.path.abspath(a), root) for a in argv]
            # Files git ignores never reach the repository: not linted.
            ignored = subprocess.run(
                ["git", "-C", root, "check-ignore", "--no-index", *rels],
                capture_output=True, text=True,
            ).stdout.split()
            rels = [r for r in rels if r not in ignored]
        else:
            rels = (git("-C", root, "ls-files") or "").splitlines()
        problems = []
        for rel in rels:
            if rel.startswith(".."):
                continue
            problems += lint_file(root, rel, base)
        if not argv or {"go.mod", "Dockerfile", "docs/spec/03-fork.md"} & set(rels):
            problems += lint_repository(root, base)
    for p in problems:
        print(f"lint: {p}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
