# configs/ima — Example IMA policies and an offline linter

Example Integrity Measurement Architecture (IMA) policies for [17.7 IMA/EVM](../../docs/17-secure-boot/17.7-ima-evm.md), plus `check-policy.py`, an offline syntax checker. The grammar is the one in the kernel ABI document [`Documentation/ABI/testing/ima_policy`](https://www.kernel.org/doc/Documentation/ABI/testing/ima_policy) (kernel 6.12 baseline). The kernel parser, `security/integrity/ima/ima_policy.c: ima_parse_rule()`, remains authoritative.

> **Measurement records, appraisal blocks.** `measure` and `audit` rules never deny anything. `appraise` rules deny access (EACCES) only when the kernel runs with `ima_appraise=enforce` (the default when `CONFIG_IMA_APPRAISE` is set and no `ima_appraise=` override is given).

## Files

| File | Action | What it does | Blocks? |
|---|---|---|---|
| [`00-pseudo-fs-exclusions.policy`](00-pseudo-fs-exclusions.policy) | `dont_measure`, `dont_appraise` | Excludes kernel-synthesized filesystems (proc, sysfs, debugfs, tracefs, tmpfs, ramfs, devpts, binfmt_misc, securityfs, selinuxfs, smackfs, cgroup v1/v2, nsfs, efivarfs, bpffs) by `fsmagic`. It mirrors the built-in default policy. IMA is first-match per action, so this file **must come first** in every concatenated policy. | no |
| [`10-measure-tcb.policy`](10-measure-tcb.policy) | `measure` | An explicit, extended version of `ima_policy=tcb`: exec, executable mmap, files read by uid 0, modules (`ima-modsig`), firmware, kexec kernel/initramfs/cmdline, the policy itself, keys added to the trusted keyrings (`KEY_CHECK`, `ima-buf`), and `CRITICAL_DATA`. Extends PCR 10. | no |
| [`20-appraise-signed-code.policy`](20-appraise-signed-code.policy) | `appraise` | Signature appraisal (`imasig`) of exec, executable mmap, firmware, kexec initramfs; `imasig\|modsig` for modules and kexec kernels; signed policy only (`POLICY_CHECK`); allowed hash algorithms for `security.ima` writes (`SETXATTR_CHECK`). | **yes** |
| [`30-appraise-root-owned-hash.policy`](30-appraise-root-owned-hash.policy) | `appraise` | `appraise fowner=0`, the `appraise_tcb` model with hashes. Detects offline tampering only if EVM protects `security.ima`. Labels with `ima_appraise=fix` on first boot. | **yes** |
| [`40-audit-exec.policy`](40-audit-exec.policy) | `audit` | Emits an `INTEGRITY_RULE` audit record with the file hash on exec and executable mmap, once per file version. For SIEM pipelines. | no |
| [`50-fsverity.policy`](50-fsverity.policy) | `measure`, `appraise` | Uses the fs-verity digest instead of a full-file hash (`digest_type=verity`, template `ima-ngv2`), and appraises `sigv3` signatures (`evmctl sign --veritysig`). Kernel 5.19+. Files must have fs-verity enabled. | **yes** (appraise rule) |
| [`check-policy.py`](check-policy.py) | — | Offline linter. See [below](#check-policypy). | — |

Policies are meant to be **concatenated** in numeric order, choosing what you need:

```bash
cat 00-pseudo-fs-exclusions.policy 10-measure-tcb.policy                              > measure-only.policy
cat 00-pseudo-fs-exclusions.policy 10-measure-tcb.policy 20-appraise-signed-code.policy > measure-appraise.policy
```

### Note on excluding tmpfs

`00-pseudo-fs-exclusions.policy` excludes tmpfs (`0x01021994`), like the kernel's default policy. This is a deliberate trade-off: tmpfs files have no persistent `security.ima`, so appraising them would fail for every file written at runtime, and measuring them floods the list. The consequence is that **code executed from tmpfs (`/tmp`, `/dev/shm`, `/run`) is neither measured nor appraised**. Compensate with `noexec` mounts ([`configs/fstab/`](../fstab/README.md)), or remove the tmpfs lines and accept a larger measurement list if you need to see what runs from tmpfs (measurement only; appraisal of tmpfs is not practical).

## Loading a policy

Every step below changes kernel state. **`[LAB ONLY]`**: test in a disposable VM with a console, because a wrong appraisal policy makes the system unbootable or unable to run any program. **`[ROOT REQUIRED: writing securityfs and the kernel command line needs root]`**.

### 1. Built-in policies at boot: `ima_policy=`

The kernel command line selects built-in policies (see [kernel-parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html)): `ima_policy=tcb`, `appraise_tcb`, `secure_boot`, `fail_securely`, `critical_data`, combinable with `|` (for example `ima_policy=tcb|appraise_tcb`). With `CONFIG_IMA_ARCH_POLICY=y` and Secure Boot on, architecture rules for modules and kexec images are added automatically ([17.7](../../docs/17-secure-boot/17.7-ima-evm.md#kernel-configuration-and-boot-parameters)). Built-in policies stay in force until a custom policy is loaded, which replaces them (the architecture rules remain).

```bash
# Debian/Ubuntu (GRUB): add to GRUB_CMDLINE_LINUX in /etc/default/grub, then update-grub
# RHEL/Fedora/SUSE:     grubby --update-kernel=ALL --args="ima_policy=tcb ima_appraise=log"
# UKI:                  put it in the signed .cmdline section (or a signed addon)
```

### 2. Custom policy at runtime: `/sys/kernel/security/ima/policy`

The ABI loads a policy by opening `ima/policy`, writing rules, and closing the file. The new policy takes effect on close. Two forms exist:

```bash
# (a) Rule text. Not allowed once POLICY_CHECK appraisal or CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS applies.
cat measure-only.policy | sudo tee /sys/kernel/security/ima/policy >/dev/null     # [LAB ONLY]

# (b) Absolute path of a policy file. The kernel reads the file itself, so it can measure and appraise it.
sudo install -m 0644 measure-appraise.policy /etc/ima/ima-policy
echo /etc/ima/ima-policy | sudo tee /sys/kernel/security/ima/policy >/dev/null    # [LAB ONLY]

# Check what is loaded (needs CONFIG_IMA_READ_POLICY=y)
sudo cat /sys/kernel/security/ima/policy
```

- The policy can be replaced **once** after boot. Later writes are refused unless `CONFIG_IMA_WRITE_POLICY=y`, in which case they **append** rules.
- A syntax error rejects the whole write. The kernel logs the reason (`journalctl -k | grep -i ima`).
- At boot, systemd loads `/etc/ima/ima-policy` automatically when built with IMA support, and the dracut `integrity` module can do the same `[VERIFY: current systemd and dracut-ng behavior, see 17.7]`. Loading it from the initramfs is required if you want appraisal to cover early user space.

### 3. Signed policy once appraisal is enforced

`20-appraise-signed-code.policy` contains `appraise func=POLICY_CHECK appraise_type=imasig`. Kernel builds with `CONFIG_IMA_APPRAISE_REQUIRE_POLICY_SIGS=y` impose the same rule. From then on:

- only form (b) works: the kernel refuses rule text written directly, and
- the policy file must carry a valid `security.ima` signature from a key on the `.ima` keyring (which, with `CONFIG_INTEGRITY_TRUSTED_KEYRING=y`, must itself be signed by a key in `.builtin_trusted_keys` or `.secondary_trusted_keys`).

```bash
# [LAB ONLY] [ROOT REQUIRED: setting security.* xattrs]
sudo evmctl ima_sign --key /path/to/ima-signing-key.pem -a sha256 /etc/ima/ima-policy
getfattr -m security.ima -d -e hex /etc/ima/ima-policy
echo /etc/ima/ima-policy | sudo tee /sys/kernel/security/ima/policy
```

Bring-up order: label the filesystem (signatures for code, or `ima_appraise=fix` for hashes), boot with `ima_appraise=log` and check the audit log for `INTEGRITY_DATA`/`appraise_data` failures, then switch to `enforce`. On Secure Boot systems with the architecture policy, `ima_appraise=` values other than `enforce` may be ignored, so prepare labels before enabling Secure Boot in the lab ([17.7 failure modes](../../docs/17-secure-boot/17.7-ima-evm.md#mechanism-card-ima-appraisal)).

## check-policy.py

Offline grammar lint. It needs no root, does not touch securityfs, and uses only the Python standard library (Python 3.8+ for the type hints with `from __future__ import annotations`).

```bash
python3 configs/ima/check-policy.py configs/ima/*.policy
# exit status: 0 = clean, 1 = errors found, 2 = usage
```

It checks: known actions, `func=`, `mask=` (with `^`), `fsmagic=` (hex), `fsuuid=` (UUID), decimal uid/gid/fowner/fgroup/pcr values (including `<`/`>` operators), `template=` only on `measure`, `keyrings=` only on `measure`, known `appraise_type`, `appraise_algos` and `digest_type` values, and `imasig|modsig` only on `MODULE_CHECK`/`KEXEC_KERNEL_CHECK`/`KEXEC_INITRAMFS_CHECK`.

Results on 2026-12-14 (Python 3.14.5):

```text
$ python3 -m py_compile configs/ima/check-policy.py   → no output, exit 0
$ python3 configs/ima/check-policy.py configs/ima/*.policy
0 error(s) in 6 file(s)
$ python3 configs/ima/check-policy.py bad.policy      # deliberately broken test file
bad.policy:1: unknown func BOGUS
bad.policy:2: template= is only valid with measure
bad.policy:3: appraise_type=sigv3 requires digest_type=verity before it
3 error(s) in 1 file(s)                               → exit 1
```

Known limitations (it is a lint, not the kernel parser):

- It does not model kernel-version differences (for example `SETXATTR_CHECK`, `digest_type=verity` and `MMAP_CHECK_REQPROT` need recent kernels) or `CONFIG_*` dependencies. A clean result does not mean your kernel accepts the rule.
- It requires `digest_type=verity` before `appraise_type=sigv3`. The current ABI document also shows a regular-file example, `appraise func=BPRM_CHECK appraise_type=sigv3`, so the linter may reject a rule that newer kernels accept `[VERIFY: sigv3 without digest_type=verity per kernel version]`.
- Templates: it accepts `ima-sigv2`, which `Documentation/security/IMA-templates.rst` defines. The ABI document's fs-verity example names `ima-sigv3`, which is not in the template list, and the linter rejects it. The comment in `50-fsverity.policy` mentioning `ima-sigv3` should be read as `ima-sigv2` `[VERIFY]`.
- It does not check that `keyrings=` is used only with `func=KEY_CHECK`, or semantic issues such as rule ordering (put `00-pseudo-fs-exclusions.policy` first).

## Security analysis

- **Protects:** measurement gives a tamper-evident record (PCR 10) for attestation ([17.6](../../docs/17-secure-boot/17.6-remote-attestation.md)); signature appraisal blocks execution of unsigned or modified code and modules; a signed policy stops root from silently weakening the policy.
- **Does not protect:** code run from excluded filesystems (tmpfs above), scripts read by an interpreter unless `FILE_CHECK` rules cover them, files in overlayfs upper layers, anything before the policy is loaded (built-in policy only), and kernel exploits. Without EVM, hash-based appraisal (`30-...`) does not detect offline tampering.
- **Operational risk:** an incomplete signature rollout denies execution of system binaries. Always stage with `ima_appraise=log` in a VM.

## References

- Kernel ABI, `ima_policy`: https://www.kernel.org/doc/Documentation/ABI/testing/ima_policy
- Kernel, *IMA Template Management Mechanism*: https://docs.kernel.org/security/IMA-templates.html
- Kernel parameters (`ima_policy=`, `ima_appraise=`, `ima_template=`): https://docs.kernel.org/admin-guide/kernel-parameters.html
- IMA documentation (community): https://ima-doc.readthedocs.io/en/latest/
