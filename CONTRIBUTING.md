# Contributing — Style Guide and Engineering Rules

Read [`ARCHITECTURE.md`](ARCHITECTURE.md) first. The rules below are mandatory for every chapter, example and script.

## 1. Language and tone

- **US technical English.** Use the exact terms of the kernel, RFCs and the relevant project (for example "security blob", "hook", "AVC", "verifier", "attach type").
- Write for senior engineers. Explain internals. Do not explain basics.
- Prefer precise statements to adjectives. "SMAP makes the CPU fault on supervisor-mode data access to user pages unless `EFLAGS.AC` is set" beats "SMAP provides strong protection".

## 2. Accuracy rules (SPEC §28)

1. Never invent a kernel API, a `CONFIG_*` symbol, an LSM hook, a sysctl, a package name, a command flag or a Rust kernel abstraction. If you cannot confirm that something exists, either leave it out or mark it `[UNVERIFIED]`.
2. Every feature gets an **"introduced in"** version (and a "removed in" version if relevant). Cite the source: a kernel doc, a commit, an LWN article or release notes.
3. Distinguish upstream from vendor from out-of-tree code (`[OUT-OF-TREE]`), and mark history (`[HISTORICAL]`).
4. Distinguish *theoretical* protection from *actual enforcement*. For example, "IMA measurement records, it does not block; appraisal blocks."
5. Distribution claims must name the release ("Ubuntu 24.04 LTS", not "Ubuntu").
6. When a source and your memory disagree, the source wins. Record the conflict in the chapter's *Verification log*.

## 3. Chapter template

```markdown
# NN — Title
> header block (see ARCHITECTURE.md §3.4)

## Contents        (local TOC, linked)
## Overview
## <sections>      (mechanism cards, internals with source refs, configuration,
                    per-distribution commands, verification commands, pitfalls)
## Security analysis (what it protects / does not protect)
## Distribution notes
## Verification log  (claims checked, sources, date, open [VERIFY] items)
## References        (local list; also feed docs/28-bibliography/fragments/)
```

Internals must cite file and function names, for example ``security/security.c: `security_file_open()` ``. Include Mermaid diagrams for call flows.

## 4. Multi-distribution commands

Whenever you show an installation command, give the equivalents in a table or a tab-like list:

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install …` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install …` |
| SUSE/openSUSE | `zypper install …` |
| Arch/Manjaro | `pacman -S …` |
| Gentoo | `emerge --ask category/pkg` (+ USE flags/kernel config) |
| Alpine | `apk add …` |
| Void | `xbps-install …` |
| NixOS | `environment.systemPackages = [ pkgs.… ];` |

If a package does not exist on a distribution, write **"not packaged"** with the alternative (build from source, a COPR/PPA/AUR/overlay, or a different tool). Never guess a package name.

## 5. Code requirements

Every example directory contains:
- a `README.md` with the purpose, the security property it demonstrates, the prerequisites (kernel version and config, packages for each family), build, run, the **expected output**, cleanup and a security analysis;
- a build file (`Makefile`, `Cargo.toml`, `go.mod`, `meson.build`);
- strict compile flags: C user space `-Wall -Wextra -Werror -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now` (and `-D_FORTIFY_SOURCE=2` with a comment where the toolchain is older); kernel C must pass `scripts/checkpatch.pl --strict` style and `W=1` cleanly; Rust `cargo clippy -- -D warnings`; shell `shellcheck` clean, with `set -euo pipefail`; Python must pass `python3 -m py_compile` and use type hints; Go `go vet`;
- error handling on every syscall or API call, and clean unload/cleanup paths.

**Least privilege**: do not run as root unless it is unavoidable. Mark such steps `[ROOT REQUIRED: reason]`. Prefer `CAP_*`-scoped execution, for example `setpriv` or `systemd-run -p AmbientCapabilities=`.

**Lab safety**: anything that changes kernel state (insmod, loading a policy, changing firewall rules, sysctl writes, enforcing mode, Secure Boot keys) is marked `[LAB ONLY]` and documented for a disposable VM. Scripts in `scripts/audit` are **read-only**. Remediation lives only in `scripts/hardening`, needs `--apply`, and defaults to dry-run.

## 6. Validation records

Record what you actually compiled or ran, with the command and the trimmed output, in `status/validation-<workstream>.md`. If something could not be tested, say why (for example "needs CONFIG_RUST kernel", "needs SELinux-enabled VM", "needs root"). **Never claim a test passed if it was not run.**

## 7. Glossary and bibliography fragments

- Glossary: `docs/27-glossary/fragments/NN-topic.md`, one entry per line:
  `- **TERM** — definition (1–3 sentences). *See:* [NN Title](../NN-topic/README.md)`
- Bibliography: `docs/28-bibliography/fragments/NN-topic.md`, one entry per line, with a category heading:
  `- **[KEY]** Author or Organization. *Title*. Version/edition, date. URL. — one-line annotation. (status: current | historical)`

Only cite sources that exist. No invented URLs.
