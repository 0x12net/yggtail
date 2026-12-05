# Plan

The only task list: the open block and the backlog. How blocks are planned,
executed and closed: the `run-block` skill. Specification: [`docs/spec/`](docs/spec/README.md).

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why).

## Current

No block is open.

## Backlog

Not scheduled. A candidate becomes a task only by the owner's decision.

- Block 5 (userspace mode, exit node): not planned (section 1.3).
- Informational findings of the 2026-12-04 audit, not triaged
  (full text: `git show 9608012:PLAN.md`, stage 6):
  - I1 verify envelope signers before parsing and validating the manifest payload;
  - I2 no expiry of manifests and invites (`not_after`);
  - I3 `join`, `trust reset --manifest` and `net verify` trust the root keys of the same file;
  - I4 partly done by 7.2; `removePeer` can still drop any configured dial; the `yggtail` group equals operator rights;
  - I5 minor: `--passphrase-file` permissions and `\r`, SIGTSTP during the prompt, `prerm`/`postrm` in the deb, unused `contrib/docker/entrypoint.sh`, upstream debug handlers answer any session.
- Soak test: 12–24 h local run with repeated path changes, resource sampling
  and recovery-time measurement (follow-up of block 4).
- Known defects: [`DEFECTS.md`](DEFECTS.md); undecided proposals: [`IDEAS.md`](IDEAS.md).
