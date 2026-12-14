# 03 — AppArmor profile for Apache httpd 2.4 with hats

**Purpose:** confine Apache and give each virtual host (or `<Location>`) its own **hat**. A hat is a child profile that the process enters and leaves at run time through `aa_change_hat(2)`. `mod_apparmor` performs these transitions per request.

**Security property:** a compromise of one vhost's application (PHP inside `mod_php`, for example) is confined to that vhost's hat. It cannot read another vhost's files or the TLS keys, which are visible only to the parent profile.

## Files

| File | Content |
|---|---|
| `usr.sbin.apache2` | profile `apache2` with hats `HANDLING_UNTRUSTED_INPUT`, `DEFAULT_URI`, `app_example_org` |
| `apparmor-hats.conf` | Apache configuration that maps a vhost to a hat (`AADefaultHatName`) |

## Prerequisites

- Debian/Ubuntu layout (`/usr/sbin/apache2`). On RHEL-family systems httpd lives at `/usr/sbin/httpd` and SELinux is the MAC, so use the SELinux examples there.
- `mod_apparmor`: `apt install libapache2-mod-apparmor` (Debian/Ubuntu), `zypper install apache2-mod_apparmor` (openSUSE/SLES) `[VERIFY: package name]`. It is not packaged for Arch, Alpine or Fedora; build it from the AppArmor source tree (`changehat/mod_apparmor`).
- AppArmor ≥ 3.0.

## Validate

```sh
make check   # PARSE OK: usr.sbin.apache2
```

## Install and test `[LAB ONLY]` `[ROOT REQUIRED]`

```sh
sudo a2enmod apparmor
sudo cp apparmor-hats.conf /etc/apache2/conf-available/ && sudo a2enconf apparmor-hats
sudo cp usr.sbin.apache2 /etc/apparmor.d/ && sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.apache2
sudo systemctl restart apache2
curl -s https://app.example.org/ >/dev/null
sudo journalctl -k -g 'profile="apache2//app_example_org"'
```

Expected output: worker processes show `apache2 (enforce)` while idle. During a request the worker's label is `apache2//app_example_org`. Denials name the hat in `profile="apache2//<hat>"`.

## Cleanup

`sudo a2disconf apparmor-hats; sudo a2dismod apparmor; sudo apparmor_parser -R /etc/apparmor.d/usr.sbin.apache2; sudo rm /etc/apparmor.d/usr.sbin.apache2; sudo systemctl restart apache2`

## Security analysis

- Hats are **cooperative**. The process changes hat with a random 64-bit token and can return to the parent only by presenting that token. Code running *inside* a hat cannot change to a sibling hat or return without the token. Anything that can read the worker's memory (the same process!) can find the token, so hats limit damage from logic bugs and file disclosure. They are not a boundary against arbitrary code execution inside the same address space. For that, use separate processes with `Px` profiles (php-fpm pools, for example).
- The parent profile must stay small: whatever the parent may do, an attacker who recovers the token can do too.
