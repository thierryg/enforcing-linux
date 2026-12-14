#!/bin/sh
# Lab 17 - print what the container process can and cannot do. POSIX sh
# (busybox) so that it runs in any image.
echo "id:            $(id)"
echo "uid_map:       $(tr -s ' ' < /proc/self/uid_map | tr '\n' ';')"
echo "gid_map:       $(tr -s ' ' < /proc/self/gid_map | tr '\n' ';')"
grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp|Seccomp_filters):' /proc/self/status
label="$(tr -d '\0' < /proc/self/attr/current 2>/dev/null)"
echo "LSM label:     ${label:-n/a}"
if touch /lks-rootfs-test 2>/dev/null; then echo "rootfs:        WRITABLE"; rm -f /lks-rootfs-test
else echo "rootfs:        read-only"; fi
if touch /tmp/lks-tmp-test 2>/dev/null; then echo "/tmp:          writable"; rm -f /tmp/lks-tmp-test
else echo "/tmp:          read-only"; fi
if [ -d /data ]; then
    if date > /data/written-by-container 2>/dev/null; then echo "/data:         writable (see owner on the host)"
    else echo "/data:         NOT writable (SELinux label or ownership)"; fi
fi
: > /tmp/lks-chown-test 2>/dev/null
if chown 0:0 /tmp/lks-chown-test 2>/dev/null; then echo "chown to 0:    allowed"; else echo "chown to 0:    denied (no CAP_CHOWN)"; fi
rm -f /tmp/lks-chown-test
