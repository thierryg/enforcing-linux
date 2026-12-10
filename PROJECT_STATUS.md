# PROJECT_STATUS

*Updated after each phase. Last update: 2026-12-10.*

## Phase tracker

| Phase | Description | Status |
|---|---|---|
| 1 | Research and architecture (`ARCHITECTURE.md`) | ✅ done |
| 2 | Documentation foundation (README, SUMMARY, CONTRIBUTING, LICENSE, skeletons, build) | ✅ done |
| 3 | Core technical documentation | 🟡 in progress (workstreams A–H) |
| 4 | Code implementation | 🟡 in progress |
| 5 | Audit toolkit | 🟡 in progress (workstream G) |
| 6 | Laboratory validation | ⬜ |
| 7 | Comparative analysis | 🟡 in progress (workstream H) |
| 8 | Final review | ⬜ |
| 9 | Final deliverables | ⬜ |

## Workstreams (Phase 3–5, run in parallel)

| WS | Chapters | Code | SPEC § |
|---|---|---|---|
| A | 01, 02, 03 | `configs/kernel/`, `scripts/kernel/` (kconfig, attack surface) | 2, 4, 6 |
| B | 04, 05, 06, 07 | `examples/{selinux,apparmor,tomoyo}`, `examples/ebpf/lsm-*`, Landlock C | 5 |
| C | 08, 09, 13 | `examples/seccomp`, `examples/c/caps-*`, mitigations report | 7, 8, 10 |
| D | 10, 11, 12 | `examples/{nftables,ebpf,python}`, `examples/rust/aya-*`, tracing | 11, 12, 14 |
| E | 14, 15 | `examples/c/drivers/01..10`, `examples/rust/kernel`, driver audit | 13 |
| F | 16, 17, 18, 19, 20 | `examples/systemd`, `configs/{ssh,pam,ima,fstab,containers}` | 9, 15–18 |
| G | 21, 22 | `scripts/{audit,reporting,network,distribution,hardening}`, Go/Rust/Python tools | 19, 20, 21 |
| H | 23, 24, 25, 26 | `labs/` | 3, 22–25 |
| I | 31 (implementation cookbook) | custom in-tree LSM, BPF LSM policy engine, kernel modules | 5, 12, 13 (owner addition) |
| J | 30 (test suites and sanity checks) | `scripts/sanity/`, `tests/sanity/` | owner addition |

## Coverage matrix

Filled in at the end of Phase 6 from `status/validation-*.md`.

## Open verification items

Collected from the `[VERIFY]` markers at Phase 8.
