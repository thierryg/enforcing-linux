# 02 — AppArmor profile for nginx

**Purpose:** confine nginx (master and workers) when it serves static content and reverse-proxies to a local upstream.

**Security property:** content is read-only even when DAC would allow writes. No interpreter or shell can be executed, so a path-traversal or module bug cannot become a webshell. Writes are limited to logs, cache and pid. The AppArmor 4.x variant also pins listening ports and the single permitted upstream (`127.0.0.1:8080`) and refuses user-namespace creation.

## Files

| File | ABI | Content |
|---|---|---|
| `usr.sbin.nginx` | 3.0 | profile `nginx` attached to `/usr/sbin/nginx` |
| `usr.sbin.nginx.v4` | 4.0 | profile `nginx-v4`: fine-grained `network ... port=` / `peer=(ip= port=)`, `deny userns` |

Do **not** load both profiles at once: both attach to `/usr/sbin/nginx`, and the parser or kernel would have to choose between overlapping attachments. Pick one.

## Prerequisites

- AppArmor ≥ 3.0 for `usr.sbin.nginx`. AppArmor ≥ 4.0 userspace for the variant, **and** a kernel that advertises fine-grained inet mediation in `/sys/kernel/security/apparmor/features/`. Mainline 7.3 advertises only `network_v9/af_unix` (no inet `ip=`/`port=` mediation) `[VERIFY: per distribution kernel]`. When the kernel lacks the feature, the parser builds a policy that the kernel can enforce, which in practice is coarse family/type mediation (apparmor.d(5), "Feature ABI").
- nginx from the distribution (`/usr/sbin/nginx`, `/etc/nginx`, `/var/lib/nginx`).

## Validate

```sh
make check      # PARSE OK: usr.sbin.nginx
make check-v4   # PARSE OK: usr.sbin.nginx.v4  (SKIP with a 3.x parser)
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED: policy load]`

```sh
sudo cp usr.sbin.nginx /etc/apparmor.d/ && sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.nginx
sudo systemctl restart nginx
ps -eZ | grep nginx          # nginx (enforce) for master and workers
curl -sI http://localhost/   # 200
# negative test: a CGI-like exec from the worker is denied
sudo journalctl -k -g 'apparmor="DENIED".*profile="nginx"'
```

## Cleanup

`sudo apparmor_parser -R /etc/apparmor.d/usr.sbin.nginx && sudo rm /etc/apparmor.d/usr.sbin.nginx && sudo systemctl restart nginx`

## Security analysis

- **Protects:** integrity of content (`deny @{NGINX_WEBROOT}/** wl`), the host's other files, exec of payloads (`deny /{usr/,}bin/** x`, `deny /tmp/** x`), and in the 4.x variant lateral movement through outbound connections.
- **Does not protect:** data served by nginx itself (anything readable under `/var/www` can leak). TLS private keys must stay readable by the master. Use `ssl_certificate_key` with a key that only root can read, together with a capability bounding set in the unit. Memory-only attacks (ROP inside the worker) remain possible but are confined to the profile.
- **PHP-FPM:** confine `php-fpm` with its own profile, or with hats via `apparmor_hat` in the pool config (php-fpm supports `apparmor_hat` `[VERIFY]`). Do not widen the nginx profile.
