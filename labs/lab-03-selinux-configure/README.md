# Lab 03 — Configure SELinux: modes, booleans, contexts and AVC analysis

> **Kernel baseline:** 6.12 LTS / 6.18 LTS (7.x notes marked; Rocky 9 ships 5.14-based RHEL kernels and Rocky 10 6.12-based ones, with the same SELinux user interface) · **Distributions:** Fedora 43, Rocky Linux 9/10 (primary); Debian 13 / Ubuntu 24.04 only as a note · **Tools:** policycoreutils (`getenforce`, `setenforce`, `restorecon`, `semanage`), libselinux-utils (`sestatus`, `matchpathcon`), audit (`ausearch`, `audit2why`), setroubleshoot-server (`sealert`), setools-console (`sesearch`), httpd · **Architectures:** x86_64, ARM64 · **Maturity:** stable upstream (SELinux mainline since 2.6.0) · **Verified:** 2026-12-14 against security/selinux/hooks.c (v6.12, `DEFINE_LSM(selinux)` flags), semanage-port(8), semanage-fcontext(8), restorecon(8), Fedora/RHEL SELinux user guides

**Lab card:** VM `fedora` / `rocky9` / `rocky10` (`labs/common/vm/create-vm.sh --distro fedora --name lab03`) · 45 min · beginner to intermediate · SPEC §5.2, §24 (lab 3) · `[LAB ONLY]`

**Contents:** [1](#1-objectives) · [2](#2-prerequisites) · [3](#3-required-packages) · [4](#4-architecture) · [5](#5-source-code) · [6](#6-configuration) · [7](#7-execution-commands) · [8](#8-expected-output) · [9](#9-verification) · [10](#10-troubleshooting) · [11](#11-cleanup) · [12](#12-security-analysis) · [13](#13-further-exercises)

## 1. Objectives

- Read the SELinux state: `getenforce`, `sestatus`, `/etc/selinux/config`, the process domain (`ps -eZ`), and file labels (`ls -Z`).
- Tell the three switches apart: the **global mode** (enforcing/permissive/disabled), **booleans** (policy switches that are compiled in and toggled at run time), and **local customizations** (`semanage` port, fcontext, permissive domain, all stored in the policy store).
- Break a working web server in the two most common ways seen in production: content **moved** from a home directory, which keeps the wrong label, and a service on a **non-standard port**. Then diagnose both with `ausearch -m AVC`, `audit2why` and `sealert`.
- Fix them the persistent way (`semanage fcontext` + `restorecon`, `semanage port`) rather than with `chcon` or `setenforce 0`.
- Show what a boolean grants by turning `httpd_can_network_connect` off and on behind a reverse proxy.

## 2. Prerequisites

- A disposable VM: `labs/common/vm/create-vm.sh --distro fedora --name lab03`, then `labs/common/vm/ssh-vm.sh lab03`. Fedora and Rocky cloud images boot with SELinux **enforcing** and the `targeted` policy.
- Root inside the VM: `[ROOT REQUIRED: setenforce, semanage and setsebool -P rewrite the loaded policy and the policy store]`.
- About 300 MB of free disk for httpd and setroubleshoot.
- Basic HTTP knowledge (status codes 200, 403, 503). No SELinux policy writing is needed here; that is [lab 04](../lab-04-selinux-custom-policy/README.md).

## 3. Required packages

| Family | Command |
|---|---|
| Fedora 43 | `dnf install httpd curl policycoreutils policycoreutils-python-utils setroubleshoot-server setools-console audit python3` |
| Rocky 9 / 10 | `dnf install httpd curl policycoreutils policycoreutils-python-utils setroubleshoot-server setools-console audit python3` (all in BaseOS/AppStream) |
| Debian 13 / Ubuntu 24.04 | Not the target. SELinux is built into the kernel but AppArmor is the active exclusive LSM; switching needs `selinux-basics selinux-policy-default auditd` plus `selinux-activate` and a relabel (see [docs/05](../../docs/05-selinux/README.md)). |

What each package provides: `policycoreutils` (`restorecon`, `setenforce`, `load_policy`), `policycoreutils-python-utils` (`semanage`, `audit2allow`, `audit2why`), `setroubleshoot-server` (`sealert` and the D-Bus analysis daemon), `setools-console` (`sesearch`, `seinfo`), `audit` (`auditd`, `ausearch`). `getenforce`, `sestatus` and `matchpathcon` come from `libselinux-utils`, which is already installed on Fedora and Rocky.

## 4. Architecture

```mermaid
flowchart LR
  C[curl 127.0.0.1:8093] --> H
  subgraph U[user space]
    H[httpd<br/>system_u:system_r:httpd_t]
    B[python3 http.server :8094<br/>unconfined_service_t]
    SM[semanage / setsebool -P] --> PS[(policy store<br/>/var/lib/selinux/targeted)]
    AD[auditd] --> AL[(/var/log/audit/audit.log)]
    AL --> AU[ausearch / audit2why / sealert]
  end
  subgraph K[kernel: SELinux LSM]
    HOOK[LSM hooks<br/>file_open, socket_bind, socket_connect]
    AVC[AVC cache]
    POL[loaded policy<br/>types, rules, booleans]
  end
  H -->|bind tcp/8093| HOOK
  H -->|read /srv/lab03www| HOOK
  H -->|connect tcp/8094| HOOK
  HOOK --> AVC --> POL
  AVC -->|denied| AD
  PS -->|load_policy| POL
  H -. ProxyPass .-> B
```

Every decision is `allow <source type> <target type>:<class> <permission>`. `httpd_t` reads `httpd_sys_content_t` files, binds `http_port_t` sockets and, only when the boolean `httpd_can_network_connect` is on, connects to any port type. The kernel caches decisions in the AVC and logs denials (`avc: denied`) through the audit subsystem. Labels on files come from extended attributes (`security.selinux`). Labels on ports come from the policy (`portcon`), and local additions made with `semanage port` are compiled into it.

On Fedora and Rocky, SELinux is the exclusive "major" LSM. In v6.12 `DEFINE_LSM(selinux)` carries `LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE`, the same flags as AppArmor, so only one of the two can be active at a time (`cat /sys/kernel/security/lsm`).

## 5. Source code

| File | Role |
|---|---|
| [`run.sh`](run.sh) | Steps `inspect`, `setup`, `diagnose`, `fix`, `boolean`, `modes`. Each state change goes through `lks_run`, so `--dry-run` prints the plan. |
| [`verify.sh`](verify.sh) | Ten read-only checks: mode, port and fcontext customizations, on-disk label, `restorecon -n` drift, boolean, domain, HTTP 200, no fresh AVC. |
| [`cleanup.sh`](cleanup.sh) | Removes the vhost, the web root and every local customization, and leaves SELinux enforcing. |

`run.sh setup` writes this virtual host to `/etc/httpd/conf.d/lks-lab03.conf`:

```apache
Listen 8093
<VirtualHost *:8093>
    DocumentRoot "/srv/lab03www"
    <Directory "/srv/lab03www">
        Require all granted
    </Directory>
    ProxyPass        "/backend/" "http://127.0.0.1:8094/"
    ProxyPassReverse "/backend/" "http://127.0.0.1:8094/"
</VirtualHost>
```

`mod_proxy` and `mod_proxy_http` are loaded by default from `/etc/httpd/conf.modules.d/00-proxy.conf`. The content is created in `/root/lab03-staging` and then **moved** with `mv`. `mv` keeps the extended attribute, so the files arrive labeled `admin_home_t`. This is the most common real-world mislabel; `cp` would instead have created new files with the label inherited from the target directory.

## 6. Configuration

The persistent SELinux settings and where they live:

| Setting | Persistent store | Runtime view | Tool |
|---|---|---|---|
| Mode at boot | `/etc/selinux/config` (`SELINUX=enforcing`) and the kernel parameters `selinux=0`, `enforcing=0` | `/sys/fs/selinux/enforce` | edit the file; `grubby --update-kernel=ALL --args=...` |
| Mode now | none (lost at reboot) | `getenforce` | `setenforce 0|1` |
| Booleans | policy store (with `-P`) | `/sys/fs/selinux/booleans/` | `setsebool [-P]`, `getsebool -a`, `semanage boolean -l` |
| File-context rules | `/etc/selinux/targeted/contexts/files/file_contexts.local` | `matchpathcon PATH` | `semanage fcontext -a/-d/-l -C` |
| Labels on disk | `security.selinux` xattr | `ls -Z`, `stat -c %C` | `restorecon`, `chcon` (temporary) |
| Port types | policy store | `semanage port -l` | `semanage port -a/-m/-d` |
| Permissive domain | policy store | `semanage permissive -l` | `semanage permissive -a httpd_t` |

Rules worth remembering:

- `restorecon` only applies the rules that exist. Without a rule for `/srv/lab03www`, the parent rule `/srv(/.*)?` gives `var_t`, which `httpd_t` cannot read either `[VERIFY: matchpathcon /srv/x prints var_t on Fedora 43 and Rocky 10]`. A rule first, then `restorecon`.
- `chcon` changes the xattr only. The next `restorecon`, or a full relabel (`touch /.autorelabel`), reverts it.
- `setsebool` without `-P` lasts until reboot. `semanage boolean -l -C` lists only what you have customized.
- Per-domain permissive mode (`semanage permissive -a httpd_t`) is a far smaller hammer than `setenforce 0`, which turns enforcement off for every domain.
- Since Linux 6.4 the kernel can no longer disable SELinux at run time (`CONFIG_SECURITY_SELINUX_DISABLE` was removed). `SELINUX=disabled` in the config file now acts only through the boot parameter path, and Fedora recommends `selinux=0` on the kernel command line instead `[VERIFY: removal release 6.4]`.

## 7. Execution commands

```bash
cd labs/lab-03-selinux-configure
./run.sh --dry-run setup          # shows every command, changes nothing
sudo ./run.sh inspect             # read-only tour
sudo ./run.sh setup               # install, mislabel, unlabeled port; httpd fails
sudo ./run.sh diagnose            # read the denials
sudo ./run.sh fix                 # semanage port/fcontext + restorecon
sudo ./run.sh boolean             # httpd_can_network_connect off -> on
sudo ./run.sh modes               # one mislabeled file, enforcing vs permissive
sudo ./verify.sh
```

The manual equivalent of `diagnose` and `fix`:

```bash
sudo ausearch -m AVC -ts recent -i                       # human-readable AVC records
sudo ausearch -m AVC -ts recent --raw | audit2why        # which rule or boolean is missing
sudo sealert -a /var/log/audit/audit.log                 # full setroubleshoot analysis
ls -laZ /srv/lab03www ; matchpathcon /srv/lab03www/index.html
sudo semanage port -a -t http_port_t -p tcp 8093
sudo semanage fcontext -a -t httpd_sys_content_t '/srv/lab03www(/.*)?'
sudo restorecon -Rv /srv/lab03www
sudo systemctl restart httpd && curl -I http://127.0.0.1:8093/
sudo setsebool -P httpd_can_network_connect on
```

`-ts recent` means the last ten minutes. Use `-ts today` or `-ts boot` for older events, and `-c httpd` to filter by command.

## 8. Expected output

The listings below are the expected output, reconstructed from the targeted policy's type names and the kernel's AVC format (`security/selinux/avc.c`). They were **not** recorded in a VM; the lab host runs AppArmor. Inode numbers, PIDs and timestamps will differ.

`run.sh inspect` (abridged):

```text
$ getenforce
Enforcing
$ sestatus
SELinux status:                 enabled
SELinuxfs mount:                /sys/fs/selinux
Loaded policy name:             targeted
Current mode:                   enforcing
Mode from config file:          enforcing
Policy MLS status:              enabled
Policy deny_unknown status:     allowed
Max kernel policy version:      33
$ semanage port -l | grep -E '^http_port_t'
http_port_t                    tcp      80, 81, 443, 488, 8008, 8009, 8443, 9000
```

`run.sh setup`, last lines, then `diagnose`:

```text
Job for httpd.service failed because the control process exited with error code.
$ systemctl status httpd
... (13)Permission denied: AH00072: make_sock: could not bind to address [::]:8093
$ ausearch -m AVC -ts recent -i
type=AVC msg=audit(12/14/2026 10:02:11.420:412) : avc:  denied  { name_bind } for  pid=4242
  comm=httpd src=8093 scontext=system_u:system_r:httpd_t:s0
  tcontext=system_u:object_r:unreserved_port_t:s0 tclass=tcp_socket permissive=0
$ ls -laZ /srv/lab03www
-rw-r--r--. 1 root root unconfined_u:object_r:admin_home_t:s0  20 Dec 14 10:02 index.html
$ sealert -a /var/log/audit/audit.log | grep ...
SELinux is preventing /usr/sbin/httpd from name_bind access on the tcp_socket port 8093.
# semanage port -a -t PORT_TYPE -p tcp 8093
```

The file denial appears only once httpd can start and a request is made (after the port is fixed and before the fcontext fix, if you run the commands by hand):

```text
avc:  denied  { getattr } for  pid=4301 comm="httpd" path="/srv/lab03www/index.html"
  scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:admin_home_t:s0
  tclass=file permissive=0
```

`run.sh fix`, `boolean` and `modes`:

```text
Relabeled /srv/lab03www from unconfined_u:object_r:admin_home_t:s0 to unconfined_u:object_r:httpd_sys_content_t:s0
Relabeled /srv/lab03www/index.html from unconfined_u:object_r:admin_home_t:s0 to unconfined_u:object_r:httpd_sys_content_t:s0
GET / -> HTTP 200   (expected 200)
proxy with boolean off -> HTTP 503   (expected 503)
type=AVC ... avc:  denied  { name_connect } for ... comm=httpd dest=8094 ... tclass=tcp_socket permissive=0
proxy with boolean on  -> HTTP 200   (expected 200)
httpd_can_network_connect --> on
enforcing : GET / -> HTTP 403   (expected 403)
permissive: GET / -> HTTP 200   (expected 200, AVC logged with permissive=1)
restored  : GET / -> HTTP 200   (expected 200)
```

## 9. Verification

```bash
sudo ./verify.sh
```

```text
[PASS] SELinux is enforcing now (getenforce)
[PASS] SELinux is enforcing at boot (/etc/selinux/config)
[PASS] tcp/8093 is labeled http_port_t (local customization)
[PASS] persistent fcontext rule exists for /srv/lab03www
[PASS] index.html is httpd_sys_content_t on disk
[PASS] restorecon -n reports no drift under /srv/lab03www
[PASS] httpd_can_network_connect is on
[PASS] httpd runs in the httpd_t domain
[PASS] GET http://127.0.0.1:8093/ returns 200
[PASS] no httpd AVC denial in the last 10 minutes

All checks passed.
```

The persistence test that matters is a reboot followed by `sudo ./verify.sh`. It proves that nothing depended on `chcon` or a non-persistent `setsebool`. For a stricter check, `sudo touch /.autorelabel && sudo reboot` relabels the whole filesystem from the rules; the web root must still be `httpd_sys_content_t` afterwards.

## 10. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `ausearch` prints `<no matches>` but access fails | The rule is `dontaudit`ed (silenced), or the error is DAC, not MAC. | `sudo semodule -DB` (disable dontaudit), retry, read the AVCs, then `sudo semodule -B`. Check `ls -l` permissions. |
| `ValueError: Port tcp/8093 already defined` | The port already has a type in the base policy or in local changes. | Use `semanage port -m` (the script falls back to it). |
| `sealert: command not found` | `setroubleshoot-server` not installed. | Install it; the analysis also works offline with `sealert -a FILE`. |
| Labels revert after a reboot | `chcon` was used, or the `fcontext` regex does not match (missing `(/.*)?`). | Use `matchpathcon` to test the rule before calling `restorecon`. |
| 503 from `/backend/` even with the boolean on | The backend is not running. | `systemctl status lks-lab03-backend`; rerun `run.sh boolean`. |
| `setenforce: SELinux is disabled` | The VM booted with `selinux=0`, or the config says `disabled`. | Fix `/etc/selinux/config`, remove `selinux=0` (`grubby --update-kernel=ALL --remove-args=selinux`), `touch /.autorelabel`, reboot. |

## 11. Cleanup

```bash
sudo ./cleanup.sh --dry-run
sudo ./cleanup.sh                     # vhost, web root, port and fcontext rules, boolean
sudo ./cleanup.sh --remove-packages   # also removes httpd and setroubleshoot-server
labs/common/vm/destroy-vm.sh lab03    # on the host
```

## 12. Security analysis

**What the lab shows.** A root-owned, world-readable file can still be unreadable to the web server, and a root-started daemon can still be unable to bind a port. The kernel enforces type rules after the DAC checks pass. A compromised `httpd_t` process cannot read `admin_home_t`, `shadow_t` or `user_home_t` files, cannot bind arbitrary ports, and cannot open outbound connections unless a boolean allows it. That last one stops a webshell from becoming a pivot or a spam relay.

**Anti-patterns this lab avoids.**

- `setenforce 0` "to make it work". This turns off enforcement for **every** domain, often forever, when one local rule was missing.
- `chcon` fixes. These are invisible to the next relabel, so the outage comes back later.
- Labeling content `httpd_sys_rw_content_t` or `public_content_rw_t` when read-only is enough. That gives a compromised server write access to its own content.
- Turning on wide booleans (`httpd_can_network_connect`, `httpd_execmem`, `httpd_unified`) without a need. Each one is an allow rule you are adding to the policy. Prefer the narrower `httpd_can_network_connect_db` or `httpd_can_network_relay`, or label the backend port `http_port_t`.

**Limits.**

- SELinux does not stop attacks that stay inside the allowed rules. A compromised `httpd_t` can still read every `httpd_sys_content_t` file, and the reverse proxy can reach the backend.
- `unconfined_t` and `unconfined_service_t` processes, such as the Python backend here, are barely restricted.
- Kernel exploits bypass the LSM entirely.
- Booleans and local modules are only as good as change control. `semanage export` produces a reviewable list of every customization; keep it in configuration management.

**Auditability.** Every denial is an audit record with source, target, class and permission. With `auditd` forwarding them centrally (see [lab 19](../lab-19-auditd/README.md)), a sudden burst of `httpd_t` denials is a strong signal of an intrusion attempt.

## 13. Further exercises

1. Run `sudo semanage permissive -a httpd_t`, re-create the mislabel, and confirm that only httpd stops being enforced (`permissive=1` in the AVC records, `getenforce` still says Enforcing). Then undo it with `semanage permissive -d httpd_t`.
2. Use `sesearch -A -s httpd_t -b httpd_can_network_connect` to list exactly what the boolean adds, and compare it with `httpd_can_network_relay`.
3. Instead of the boolean, label the backend port: `semanage port -a -t http_port_t -p tcp 8094`, with the boolean off. Which approach grants less?
4. Serve user directories (`UserDir public_html`) and find the boolean (`httpd_enable_homedirs`) and label (`httpd_user_content_t`) that the policy expects.
5. Export all local customizations with `semanage export > lab03.semanage`, rebuild the VM, and replay them with `semanage import < lab03.semanage`.
6. Boot once with `enforcing=0` on the kernel command line and compare `sestatus` "Current mode" with "Mode from config file".

See also: [docs/05 SELinux](../../docs/05-selinux/README.md), [lab 04](../lab-04-selinux-custom-policy/README.md), `../../examples/selinux/`.

## Verification log

- Kernel side: in v6.12, `security/selinux/hooks.c` declares `DEFINE_LSM(selinux)` with `.flags = LSM_FLAG_LEGACY_MAJOR | LSM_FLAG_EXCLUSIVE`, the same as AppArmor (`security/apparmor/lsm.c`). Fetched from git.kernel.org on 2026-12-14.
- Package names are the standard Fedora/RHEL names. `semanage` is in `policycoreutils-python-utils` and `sealert` in `setroubleshoot-server`. A container check of the Fedora repositories was not possible in this session (container runs were not permitted).
- `run.sh` and `cleanup.sh` were run with `--dry-run` on the lab host; a real run was refused by the VM guard (`systemd-detect-virt --vm` reports `none`). See `validation-L1b.md`.
- **Not tested:** the full run in a Fedora/Rocky VM. The section 8 outputs are reconstructed.
- Open items: `[VERIFY: matchpathcon /srv/x prints var_t on Fedora 43 and Rocky 10]`; `[VERIFY: tcp/8093 and tcp/8094 carry no explicit port type in the targeted policy; the script falls back to semanage port -m]`; `[VERIFY: removal release 6.4]` of `CONFIG_SECURITY_SELINUX_DISABLE`.

## References

- Kernel documentation, *SELinux*: https://docs.kernel.org/admin-guide/LSM/SELinux.html
- Kernel source, `security/selinux/hooks.c` (v6.12): https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/security/selinux/hooks.c?h=v6.12
- Fedora Quick Docs, *Getting started with SELinux*: https://docs.fedoraproject.org/en-US/quick-docs/selinux-getting-started/
- Red Hat, *Using SELinux* (RHEL 9): https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/using_selinux/index
- SELinux Notebook: https://github.com/SELinuxProject/selinux-notebook
- semanage-port(8), semanage-fcontext(8), restorecon(8), ausearch(8), sealert(8): https://man7.org/linux/man-pages/ (and the `policycoreutils` man pages in the VM)
- httpd_selinux(8) (generated by `sepolicy manpage -d httpd_t`): https://linux.die.net/man/8/httpd_selinux
