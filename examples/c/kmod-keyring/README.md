# kmod-keyring — dedicated restricted keyring and in-kernel PKCS#7 verification (`kkeyring`)

> **Kernel baseline:** 6.12 LTS (also built against 6.8.0-149-generic, Ubuntu 22.04 HWE) · **Architectures:** x86_64, ARM64 ·
> **Maturity:** teaching example · **SPEC:** §4.1 (kernel keyrings), §16 (signature verification) · **Walkthrough:** [31.3](../../../docs/31-implementation-cookbook/31.3-kernel-modules-for-security.md#3-kkeyring--a-dedicated-keyring-and-pkcs7-verification)

## Purpose

This module shows the pattern that in-kernel consumers use (IMA's `.ima`, the
`.platform`/`.machine` keyrings, module signature checking) **from a loadable module**:

1. `keyring_alloc()` creates a private keyring `.kkeyring_demo`. It is owned by root, not
   charged to any quota (`KEY_ALLOC_NOT_IN_QUOTA`) and pinned (`KEY_ALLOC_SET_KEEP`), with a
   **custom link restriction**: only `asymmetric` keys (X.509 certificates) may be added, and
   only until the keyring is **sealed**.
2. `verify_pkcs7_signature()` checks a detached DER PKCS#7/CMS signature over a file with
   **that keyring as the only trust anchor**. The kernel's builtin and secondary keyrings
   are not involved.

### Why not `restrict_link_by_builtin_trusted()`?

It is declared in `include/keys/system_keyring.h`, but in both 6.8 and 6.12
`certs/system_keyring.c` exports only `verify_pkcs7_signature` (and the other
`verify_*` functions) to modules. `restrict_link_by_builtin_trusted`,
`restrict_link_by_signature` and `restrict_link_reject` are **not exported**. You can check
this in the 6.8 `Module.symvers` and with `grep EXPORT_SYMBOL` in the 6.12 tree. A
module therefore has to supply its own `key_restrict_link_func_t`, which this example does.
In-tree code can use the builtin restriction.

## Prerequisites

`CONFIG_KEYS=y`, `CONFIG_ASYMMETRIC_KEY_TYPE=y`, `CONFIG_X509_CERTIFICATE_PARSER`,
`CONFIG_PKCS7_MESSAGE_PARSER=y`, `CONFIG_SYSTEM_DATA_VERIFICATION=y` (all `=y` on the lab host's
6.8 kernel and in 6.12 x86_64 `defconfig`-based builds with module signing). User-space tools: `keyutils` and `openssl`.

| Family | Command |
|---|---|
| Debian/Ubuntu/Mint/Kali | `apt install keyutils openssl` |
| RHEL/Fedora/CentOS Stream/Rocky/Alma/Oracle/Amazon | `dnf install keyutils openssl` |
| SUSE/openSUSE | `zypper install keyutils openssl` |
| Arch/Manjaro | `pacman -S keyutils openssl` |
| Gentoo | `emerge --ask sys-apps/keyutils dev-libs/openssl` |
| Alpine | `apk add keyutils openssl` |
| Void | `xbps-install keyutils openssl` |
| NixOS | `environment.systemPackages = [ pkgs.keyutils pkgs.openssl ];` |

## Build (no privileges)

```sh
make
make checkpatch
```

**Recorded result (2026-12-10):** builds with no warnings at `W=1` against `6.8.0-149-generic`, and
modpost resolves `keyring_alloc`, `verify_pkcs7_signature`,
`kernel_read_file_from_path_initns` and `key_type_asymmetric`. checkpatch reports `0/0/0`. The module was **never loaded**. Against the 6.12.121 tree (`defconfig`-based build in the scratchpad), the source compiles with no warnings at `W=1` and modpost resolves every symbol (checked with a negative control). The final `.ko` link was later completed by the workstream lead, after `modules_prepare` + `modules` in that tree: the `.ko` links with no warnings and vermagic `6.12.121-g3e7db16b023d` (see `status/validation-I.md` §3). Never loaded.

## Run `[LAB ONLY]`

Creating the test key and signing need no privileges:

```sh
openssl req -new -x509 -newkey rsa:3072 -sha256 -nodes -days 7 \
    -subj "/CN=kkeyring lab key/" -keyout lab.key -outform DER -out lab.der
echo "policy v1" > /tmp/policy.txt
openssl cms -sign -binary -noattr -md sha256 -in /tmp/policy.txt \
    -signer <(openssl x509 -inform DER -in lab.der) -inkey lab.key \
    -outform DER -out /tmp/policy.txt.p7s          # detached by default without -nodetach
```

The kernel steps are `[ROOT REQUIRED: loading a module needs CAP_SYS_MODULE; the keyring grants write only to uid 0; the parameter files are 0600]`:

```sh
insmod ./kkeyring.ko
KR=$(cat /sys/module/kkeyring/parameters/keyring_id)
keyctl padd asymmetric "" "$KR" < lab.der        # allowed: asymmetric, not sealed
echo 1 > /sys/module/kkeyring/parameters/seal
keyctl padd asymmetric "" "$KR" < lab.der        # now refused: Operation not permitted
keyctl add user x y "$KR"                        # refused anyway: wrong key type

echo /tmp/policy.txt     > /sys/module/kkeyring/parameters/data_path
echo /tmp/policy.txt.p7s > /sys/module/kkeyring/parameters/sig_path
echo 1 > /sys/module/kkeyring/parameters/verify && echo VERIFIED
echo tampered >> /tmp/policy.txt
echo 1 > /sys/module/kkeyring/parameters/verify  # fails: Key was rejected by service (EKEYREJECTED)
```

### Expected output (illustrative, not observed: the module was not loaded)

```
kkeyring: keyring .kkeyring_demo created, serial 912345678
kkeyring: keyring 912345678 sealed
kkeyring: verify /tmp/policy.txt with /tmp/policy.txt.p7s: OK (0)
kkeyring: verify /tmp/policy.txt with /tmp/policy.txt.p7s: REJECTED (-129)
```

`-129` is `EKEYREJECTED` on x86_64/arm64 (the generic errno table). `-ENOKEY` (-126) means that
no certificate in the keyring matches the signer. `-EBADMSG` (-74) means the PKCS#7 blob is
malformed `[VERIFY: exact errno for each failure path in crypto/asymmetric_keys/pkcs7_verify.c]`.

## Cleanup `[LAB ONLY]` `[ROOT REQUIRED: module removal]`

```sh
rmmod kkeyring     # revokes the keyring; the key GC frees it later
rm -f lab.key lab.der /tmp/policy.txt /tmp/policy.txt.p7s
make clean
```

## Security analysis

**What it protects:** a consumer that trusts data only after `verify_pkcs7_signature()`
succeeds against a sealed keyring cannot be fed data signed by any other key. That includes
keys in the builtin, secondary, MOK or platform keyrings. Sealing removes the run-time window
in which root could add a key.

**What it does NOT protect:**
- Root before sealing. Root can add any certificate. In-tree keyrings solve this with a
  signature-chain restriction (`restrict_link_by_builtin_trusted`), which modules cannot call
  (see above).
- Root after sealing, without lockdown. Root can `rmmod`/reload the module (a new, empty keyring), or
  load another module. Pair this with lockdown, module signing and `CONFIG_MODULE_SIG_FORCE` (chapter 17).
- The data source. `kernel_read_file_from_path_initns()` passes `READING_POLICY` to the
  `kernel_read_file` LSM hook, so IMA appraisal or LoadPin policies apply, but the
  path comes from a root-only parameter. A design that takes the path from less-privileged
  input would be a confused-deputy bug.
- Revocation. Nothing checks the `.blacklist` keyring in this path `[VERIFY: whether pkcs7_validate_trust() consults the blacklist for certificates in a non-system keyring]`.

**Lifetime pitfall (handled):** the restriction function is module text referenced from a
keyring that user space may still hold a reference to after `rmmod`. The module revokes the
keyring in `module_exit`. `__key_link_begin()` refuses to link into a revoked keyring before it calls
the restriction, and `key_revoke()` takes the same `key->sem` that link operations hold.
Together these guarantee that `kkr_restrict()` is never called after unload.
