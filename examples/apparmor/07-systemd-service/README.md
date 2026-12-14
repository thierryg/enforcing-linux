# 07 — AppArmor profile for a systemd service

**Purpose:** confine a service by name with `AppArmorProfile=` instead of by binary path. Combine it with systemd's sandboxing directives.

**Security property:** two independent layers. systemd builds a restricted execution environment (mount namespace with `ProtectSystem=strict`, empty capability bounding set, seccomp `SystemCallFilter=`, `RestrictAddressFamilies=`). AppArmor then mediates every file, network and signal operation inside it. A bug in one layer (a missed bind mount, a syscall the filter allows) does not remove the other.

## Files

| File | Content |
|---|---|
| `metrics-exporter` | profile `metrics-exporter` (no attachment path) |
| `metrics-exporter.service` | hardened unit using `AppArmorProfile=metrics-exporter` |

## Prerequisites

- systemd ≥ 247 (`ProtectProc=`, `ProcSubset=`). `AppArmorProfile=` itself is much older. Lab host: systemd 249.
- AppArmor ≥ 3.0, enabled (`aa-enabled` → `Yes`).

## Validate

```sh
make check                                           # PARSE OK: metrics-exporter
systemd-analyze verify metrics-exporter.service      # only complains that the binary is absent
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED]`

```sh
sudo cp metrics-exporter /etc/apparmor.d/ && sudo apparmor_parser -r /etc/apparmor.d/metrics-exporter
sudo cp metrics-exporter.service /etc/systemd/system/ && sudo systemctl daemon-reload
sudo systemctl start metrics-exporter
cat /proc/$(systemctl show -p MainPID --value metrics-exporter)/attr/current   # metrics-exporter (enforce)
systemd-analyze security metrics-exporter            # exposure score
```

If the profile is **not** loaded, the unit fails with `Failed to prepare AppArmor profile change to metrics-exporter` (systemd.exec(5): "Profiles must already be loaded in the kernel, or the unit will fail"). That is the safe default. `AppArmorProfile=-metrics-exporter` would ignore the error and run unconfined.

## Cleanup

`sudo systemctl disable --now metrics-exporter; sudo rm /etc/systemd/system/metrics-exporter.service; sudo systemctl daemon-reload; sudo apparmor_parser -R /etc/apparmor.d/metrics-exporter; sudo rm /etc/apparmor.d/metrics-exporter`

## Security analysis

- With `NoNewPrivileges=yes`, AppArmor permits only transitions to profiles that are a *subset* of the current confinement (the `post_nnp_subset` feature). Here the profile change happens before exec, from the unconfined systemd, so it is allowed.
- `DynamicUser=yes` makes the UID ephemeral. `owner` rules still work because the state directories are owned by that UID.
- Commands prefixed with `+` in `ExecStart=` bypass `AppArmorProfile=` (systemd.exec(5)). Do not use them in confined units.
