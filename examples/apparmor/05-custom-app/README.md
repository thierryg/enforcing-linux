# 05 — AppArmor profiles for a custom application

**Purpose:** show how to write a profile for an in-house application from scratch: a long-running agent (`/opt/acme/bin/acme-agent`) that execs a helper (`/opt/acme/libexec/acme-collect`). Each binary gets its own profile, with a named discrete transition (`Px -> acme-collect`) between them.

**Security property:** each binary gets only what it needs. The network-facing agent cannot read the inventory sources. The helper, which reads many system files, cannot use the network (`audit deny network`). Resource ceilings (`set rlimit`) are enforced by AppArmor when the profile attaches. Every read of the credential file is audited.

## Files

| File | ABI | Content |
|---|---|---|
| `opt.acme.bin.acme-agent` | 3.0 | profiles `acme-agent` and `acme-collect` |
| `opt.acme.bin.acme-agent.v4` | 4.0 | `acme-agent-v4`: egress pinned to `192.0.2.10:443` + DNS, `deny userns`/`io_uring`/`mqueue`, `priority=` override |

## Building a profile for your own application (workflow)

```sh
# [LAB ONLY][ROOT REQUIRED: policy load]
sudo aa-autodep /opt/acme/bin/acme-agent      # skeleton profile in complain mode
sudo aa-genprof /opt/acme/bin/acme-agent      # interactive: run the app, then (S)can
# exercise every code path (start, reload, report upload, error paths, shutdown)
sudo aa-logprof                               # review every suggestion; reject globbing that is too wide
sudo aa-enforce /opt/acme/bin/acme-agent
```

Review rules: never accept `/** rw`, `capability sys_admin`, `ux`, or `/{usr/,}bin/* ix` from `aa-logprof` without a written justification. Prefer `owner` on per-user data, use `audit` on secrets, and give helpers their own profiles (`Px`) instead of `ix`.

## Validate

```sh
make check      # PARSE OK: opt.acme.bin.acme-agent
make check-v4   # PARSE OK: opt.acme.bin.acme-agent.v4 (needs apparmor_parser >= 4.0; priority= needs 4.1)
```

## Expected runtime behavior (once loaded)

| Action | Result |
|---|---|
| agent reads `/etc/acme/credentials.json` | allowed, `apparmor="AUDIT"` record |
| agent execs `/bin/sh` | `apparmor="DENIED" operation="exec"` |
| agent execs the helper | label becomes `acme-collect`, environment scrubbed (`Px`) |
| helper calls `socket(AF_INET, ...)` | `apparmor="DENIED" operation="create" class="net"` (audited deny) |
| agent opens 1025 files | `EMFILE` (rlimit nofile 1024 set by the profile) |

## Cleanup

`sudo apparmor_parser -R /etc/apparmor.d/opt.acme.bin.acme-agent && sudo rm /etc/apparmor.d/opt.acme.bin.acme-agent`

## Security analysis

`Px` scrubs dangerous environment variables (`LD_PRELOAD` and the others that glibc's secure-execution mode drops). Lower-case `px` does not, so use `Px` unless the helper really needs the environment. `set rlimit` only lowers limits, and it applies when the profile attaches (at exec), not retroactively. The fine-grained network variant gives real egress control only on kernels that advertise inet mediation (see 02-nginx).
