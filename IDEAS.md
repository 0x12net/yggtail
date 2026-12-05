# Ideas

Proposals nobody has decided on yet: the agent's own, or rough notes of the
owner. Not a task list: an idea becomes work only by the owner's decision,
then it moves to `PLAN.md` (backlog or a block task). Newest first.

Rules:

- Ideas go here, not into code, `PLAN.md` or the spec.
- Record one only when it addresses an evident problem and carries evidence.
  Check this file first; a rejected idea is not proposed again without new
  evidence.
- New ideas are listed in the block report, one line each. Workers and
  reviewers put ideas in their reports; the orchestrator records them here.

Format:

```
## IDEA-NN [ ] title (YYYY-MM-DD)
- problem: what is wrong or missing, with evidence (file:line, test, bench
  measurement, audit finding)
- idea: the change, in a few lines; spec sections it would touch
- cost / risk: size, compatibility, security invariants (section 13) at stake
- decision: owner's answer and date; when accepted, the block/task it became
```

Status: `[ ]` waiting, `[+]` accepted (moved to PLAN.md), `[-]` rejected (say
why, keep the entry so it is not proposed again).

---

## IDEA-01 [ ] Pin the golangci-lint version in CI (2026-12-05)
- problem: `.github/workflows/ci.yml` runs golangci-lint-action without
  `version:`, so CI takes the latest release (2.15.0) while
  `scripts/check.sh` uses whatever is installed locally (2.13.1). The newer
  errcheck failed CI on `src/core/yggtail_handshake_test.go:317` although
  the local check passed (block 11.1).
- idea: set `version: v2.15.0` in the lint step and name the same version in
  `scripts/check.sh` (warn on mismatch, or run the pinned Docker image when
  the local binary differs); bump both together.
- cost / risk: two lines plus a version check; lint upgrades become
  deliberate commits. No security invariants involved.
- decision:
