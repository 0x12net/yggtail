---
name: run-block
description: Work through the open block of yggtail PLAN.md on its block/<N> branch - task by task, docs update, tests, checks, review, one commit per task - then land it on yggtail as one squash commit; or plan a new block from an audit or an owner's request. Use when asked to continue the plan, do the next tasks, or turn findings into a block.
---

# Run a block

You own `PLAN.md`, `DEFECTS.md`, `docs/spec/15-decisions.md`, the block
branches and the commits. Everything in the repository is English. Also
follow `CLAUDE.local.md` if present.

This skill is the only full description of the process; `CLAUDE.md` has a
summary, `PLAN.md` only the tasks.

## Branches and commits

- `yggtail` is the main branch (`develop` mirrors upstream). Block `N` lives
  on `block/N`, created from `yggtail` when the block starts, never deleted.
  Task ids are `N.M`. Blocks 0–7 were called stages and are closed; their
  commits are `stage N.M: ...` / `stage N: ...`.
- On `block/N`: one commit per task, `block N.M: <summary>`, body = bullet
  list of what changed and how it was checked. Other subjects there: `plan:`,
  `docs:`, `test:`, `fix:`, `build:`, `ci:`, `refactor:`, `deps:`, `agents:`.
- On `yggtail`: only `block N: <title>` (squashed block), `docs: <summary>`,
  `release <tag>: ...` and upstream merges. `scripts/git-hooks/commit-msg`
  enforces this; `pre-commit` runs `scripts/check.sh` on `yggtail`
  (`--quick` for a Markdown-only commit).
- `docs:` on `yggtail` is for documentation fixes outside a block: only
  Markdown files, never `CHANGELOG.md` (the hook refuses anything else),
  and no change of behavior, decision, invariant or wire format (those go
  through a block with the code). One commit per fix, body as for a task;
  with no block open it needs no plan entry.

## Block format in `PLAN.md` (under "Current")

```
## Block N. Title (source: audit / owner's decision, YYYY-MM-DD)

One paragraph: why, threat model or scope. Findings table if it is an audit.

- [ ] N.1 <one-line summary>
  - do: what changes, files, spec sections or `doc.go` to update
  - check: unit tests; bench test names
- [ ] N.2 ...

**Acceptance:** what must pass to close the block.
```

## Plan a block (audit report or owner's request)

1. `git switch yggtail` (clean tree), `git switch -c block/N` with the next
   free number (`git branch --list 'block/*'`).
2. Read `docs/spec/README.md`, then the sections the request touches and
   `docs/spec/13-security.md`. Check each claim against the code before
   writing a task for it.
3. Write the block into `PLAN.md` under "Current" in the format above:
   why, findings table (for an audit), tasks with `do:` and `check:`, order,
   acceptance. Decisions the owner must make are asked, not
   assumed.
4. Commit on `block/N`: `plan: specify block N`. Stop and show the owner a
   short summary unless told to proceed.

## Execute the block (on `block/N`)

For each task in order:

1. Mark it `[~]`. Read the code and `doc.go` of the packages it touches,
   the spec sections it names and section 13; for upstream packages also
   `docs/spec/11-core-changes.md`.
2. Tests, then code. In the same commit: a changed invariant, decision or
   wire format updates the spec (owner's decision required); a new design
   decision goes to section 15 with the next number; a changed purpose or
   rationale updates the package's `doc.go`.
3. `go test ./<pkg>/` in the loop, then `scripts/check.sh`. Heavy benches
   (`test/netns/docker.sh -test.run '...'`, `test/<bench>/run.sh`,
   `scripts/fuzz.sh`) run only when the task writes or changes that bench
   scenario, or on the owner's command; record bench results in the commit
   body.
4. Review: start the `reviewer` agent for tasks that touch network input,
   trust, ACL/nft, DNS, keys, invites, core or packaging (skip for docs-only
   and test-only tasks). Diff range: the task's changes on `block/N`. Fix
   `changes requested` findings, re-run checks.
5. Mark `[x]` in `PLAN.md` and commit everything as `block N.M: <summary>`.
   Defects found but not fixed go to `DEFECTS.md` in the same commit.

Parallel work is the exception: only when two ready tasks touch disjoint
packages, start one `worker` per task with `isolation: "worktree"` in a
single message (base branch `block/N`), then review and cherry-pick each
branch onto `block/N` in plan order and run `scripts/check.sh` after each.
Worktrees live in the repository under `.claude/worktrees/` (git-ignored),
never elsewhere. Once a worker's commits are on `block/N`, remove its
worktree and branch (`git worktree remove`, `git branch -D`); keep a
worktree with uncommitted changes and report it.
Pick `model: opus` for core, trust, crypto, nft and protocol work; `sonnet`
for docs, packaging, CLI text and test fixtures.

## Close the block

1. On `block/N`: check every acceptance item; `scripts/check.sh`;
   `scripts/benches.py` lists the heavy benches the block's changes call
   for. They are not run automatically: put the list in the report and run
   them on the owner's command. `docs/usage.md` matches the behavior; the
   feature list in `README.md` is still true.
2. Make sure every decision worth keeping is in the spec (section 15 or the
   subsystem section). Remove the block text from `PLAN.md` (leave "No block
   is open." under "Current"). Commit `plan: close block N`.
3. Land it: `git switch yggtail && git merge --squash block/N`, then one
   commit `block N: <title>`. Its body is the block's only record: source
   (audit, owner's decision) and dates, `- N.M <summary>` per task, checks
   and bench results, branch name. The pre-commit hook runs `scripts/check.sh`.
   `block/N` stays.
4. Report to the owner: one line per task, the `scripts/benches.py` list
   (and results of benches run), open questions,
   new defects, new entries in `IDEAS.md`. Never push.

## Release (only on the owner's command)

1. On `yggtail`, no block open: `scripts/check.sh --full` and the container
   benches the owner names (`scripts/benches.py <previous-tag>` lists them).
2. `CHANGELOG.md`: a new section at the top (below the header and template)
   in its Keep a Changelog format, `## [<tag>] - YYYY-MM-DD` with
   Added / Changed / Removed / Fixed / Security, written for users from the
   squash commit bodies of the blocks since the previous yggtail tag
   (`git log --grep '^block' <prev-tag>..yggtail`). Upstream's entries below
   stay untouched.
3. Commit `release <tag>: changelog` on `yggtail`, then an annotated tag
   `git tag -a <tag> -m "<tag>"`. The tag is a plain `vX.Y.Z` from `v1.0.0`
   (section 15 item 150; the version number is the owner's choice):
   `contrib/semver/version.sh` ignores `v0.x` and pre-release tags. Never
   push the commit or the tag without the owner's command.
4. After the owner pushes the tag: the packages workflow uploads one
   `SHA256SUMS` per package artifact; concatenate them into one
   `SHA256SUMS` release asset next to the packages.

## Upstream sync

Not a block: on `yggtail`, `git merge upstream/develop` (merge commit), walk
`docs/spec/11-core-changes.md` as a checklist, `scripts/check.sh --full`. An
open block then rebases or merges `yggtail` into `block/N` before closing.

For Ironwood, compare the revision in src/ironwood/ORIGIN with the incoming revision, copy the packages and license notices, rewrite internal import paths, and regenerate upstream.sha256 from those pristine production Go files before reapplying fork changes. Review the Ironwood entries in spec 11 and update ORIGIN.
