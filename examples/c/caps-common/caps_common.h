/* SPDX-License-Identifier: MIT */
/*
 * caps_common.h - libcap-free helpers shared by the examples/c/caps-* demos.
 *
 * Everything here talks to the kernel directly:
 *   - capget(2)/capset(2) through syscall(2) with _LINUX_CAPABILITY_VERSION_3
 *     (two 32-bit words per set, enough for capabilities 0..63);
 *   - prctl(2) for the bounding set, the ambient set and the securebits;
 *   - unshare(2) + /proc/self/{uid_map,gid_map,setgroups} to enter a fresh
 *     user namespace, which is the only way an unprivileged user can hold
 *     capabilities (they are then valid only for objects owned by that
 *     namespace, see user_namespaces(7)).
 *
 * Header-only on purpose: each example stays a single translation unit.
 */
#ifndef CAPS_COMMON_H
#define CAPS_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/securebits.h>

/* Older libc UAPI copies may miss the newest capabilities. */
#ifndef CAP_PERFMON
#define CAP_PERFMON 38
#endif
#ifndef CAP_BPF
#define CAP_BPF 39
#endif
#ifndef CAP_CHECKPOINT_RESTORE
#define CAP_CHECKPOINT_RESTORE 40
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_IS_SET 1
#define PR_CAP_AMBIENT_RAISE 2
#define PR_CAP_AMBIENT_LOWER 3
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif

#define CAPS_MAX 64 /* capacity of a v3 capget/capset word pair */

static const char *const cap_names[] = {
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid",
	"kill", "setgid", "setuid", "setpcap", "linux_immutable",
	"net_bind_service", "net_broadcast", "net_admin", "net_raw",
	"ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot",
	"sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
	"sys_resource", "sys_time", "sys_tty_config", "mknod", "lease",
	"audit_write", "audit_control", "setfcap", "mac_override",
	"mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read",
	"perfmon", "bpf", "checkpoint_restore",
};
#define CAP_NAMES_N ((int)(sizeof(cap_names) / sizeof(cap_names[0])))

struct capsets {
	uint64_t eff, prm, inh;
};

static inline const char *cap_name(int c)
{
	return (c >= 0 && c < CAP_NAMES_N) ? cap_names[c] : "unknown";
}

/* /proc/sys/kernel/cap_last_cap is the authoritative upper bound (3.2+). */
static inline int cap_last_cap(void)
{
	FILE *f = fopen("/proc/sys/kernel/cap_last_cap", "re");
	int v = CAP_NAMES_N - 1;

	if (f) {
		if (fscanf(f, "%d", &v) != 1)
			v = CAP_NAMES_N - 1;
		fclose(f);
	}
	if (v >= CAPS_MAX)
		v = CAPS_MAX - 1;
	return v;
}

static inline int caps_get(struct capsets *s)
{
	struct __user_cap_header_struct h = {
		.version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
	struct __user_cap_data_struct d[_LINUX_CAPABILITY_U32S_3];

	memset(d, 0, sizeof(d));
	if (syscall(SYS_capget, &h, d) != 0)
		return -1;
	s->eff = (uint64_t)d[1].effective << 32 | d[0].effective;
	s->prm = (uint64_t)d[1].permitted << 32 | d[0].permitted;
	s->inh = (uint64_t)d[1].inheritable << 32 | d[0].inheritable;
	return 0;
}

static inline int caps_set(const struct capsets *s)
{
	struct __user_cap_header_struct h = {
		.version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
	struct __user_cap_data_struct d[_LINUX_CAPABILITY_U32S_3];

	d[0].effective = (uint32_t)s->eff;
	d[1].effective = (uint32_t)(s->eff >> 32);
	d[0].permitted = (uint32_t)s->prm;
	d[1].permitted = (uint32_t)(s->prm >> 32);
	d[0].inheritable = (uint32_t)s->inh;
	d[1].inheritable = (uint32_t)(s->inh >> 32);
	return (int)syscall(SYS_capset, &h, d);
}

static inline uint64_t cap_bit(int c)
{
	return (uint64_t)1 << c;
}

/* Build the bounding-set mask with PR_CAPBSET_READ (2.6.25+). */
static inline uint64_t caps_bounding(void)
{
	uint64_t m = 0;
	int last = cap_last_cap();

	for (int c = 0; c <= last; c++)
		if (prctl(PR_CAPBSET_READ, (unsigned long)c, 0, 0, 0) == 1)
			m |= cap_bit(c);
	return m;
}

/* Build the ambient-set mask with PR_CAP_AMBIENT_IS_SET (4.3+). */
static inline uint64_t caps_ambient(void)
{
	uint64_t m = 0;
	int last = cap_last_cap();

	for (int c = 0; c <= last; c++)
		if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET,
			  (unsigned long)c, 0, 0) == 1)
			m |= cap_bit(c);
	return m;
}

static inline void caps_print_mask(const char *label, uint64_t m)
{
	int last = cap_last_cap();
	int n = 0;

	printf("  %-4s 0x%016" PRIx64 " ", label, m);
	if (m == 0) {
		printf("(none)\n");
		return;
	}
	if ((m & ((cap_bit(last) << 1) - 1)) == ((cap_bit(last) << 1) - 1)) {
		printf("(all %d)\n", last + 1);
		return;
	}
	for (int c = 0; c <= last; c++) {
		if (m & cap_bit(c)) {
			if (n++ > 6) {
				printf(",...");
				break;
			}
			printf("%s%s", n > 1 ? "," : "", cap_name(c));
		}
	}
	printf("\n");
}

static inline void caps_report(const char *title)
{
	struct capsets s;
	int sb = prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);

	printf("[%s] uid=%u euid=%u\n", title, (unsigned)getuid(),
	       (unsigned)geteuid());
	if (caps_get(&s) != 0) {
		perror("capget");
		return;
	}
	caps_print_mask("Eff", s.eff);
	caps_print_mask("Prm", s.prm);
	caps_print_mask("Inh", s.inh);
	caps_print_mask("Bnd", caps_bounding());
	caps_print_mask("Amb", caps_ambient());
	printf("  securebits=0x%02x no_new_privs=%d\n", sb < 0 ? 0 : sb,
	       prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
}

static inline int write_file(const char *path, const char *buf)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t len = (ssize_t)strlen(buf);

	if (fd < 0)
		return -1;
	if (write(fd, buf, (size_t)len) != len) {
		int e = errno;

		close(fd);
		errno = e;
		return -1;
	}
	return close(fd);
}

/*
 * Enter a new user namespace (plus extra CLONE_* flags) and map the
 * caller's uid/gid to 0. After this the process holds a full permitted and
 * effective set *in the new namespace* (kernel/user_namespace.c:
 * create_user_ns() -> set_cred_user_ns() gives the creator full caps).
 */
static inline int enter_userns(int extra_flags)
{
	char map[64];
	uid_t uid = getuid();
	gid_t gid = getgid();

	if (unshare(CLONE_NEWUSER | extra_flags) != 0) {
		perror("unshare(CLONE_NEWUSER)");
		return -1;
	}
	/* Required since 3.19 before an unprivileged gid_map write. */
	if (write_file("/proc/self/setgroups", "deny") != 0 && errno != ENOENT) {
		perror("write setgroups");
		return -1;
	}
	snprintf(map, sizeof(map), "0 %u 1\n", (unsigned)uid);
	if (write_file("/proc/self/uid_map", map) != 0) {
		perror("write uid_map");
		return -1;
	}
	snprintf(map, sizeof(map), "0 %u 1\n", (unsigned)gid);
	if (write_file("/proc/self/gid_map", map) != 0) {
		perror("write gid_map");
		return -1;
	}
	return 0;
}

/* True if the effective set already holds `c` (e.g. run via unshare -Ur). */
static inline int have_cap(int c)
{
	struct capsets s;

	return caps_get(&s) == 0 && (s.eff & cap_bit(c));
}

#endif /* CAPS_COMMON_H */
