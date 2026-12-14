// SPDX-License-Identifier: MIT
/*
 * allowlist_ls.c - libseccomp equivalent of ../02-allowlist-arch (errno and
 * kill scenarios) and ../03-arg-filter (scalar argument checks).
 *
 * libseccomp (>= 2.5 for SCMP_A*_32 and SCMP_ACT_KILL_PROCESS) generates the
 * architecture check, the x32 handling and the jump tables that the raw cBPF
 * examples write by hand. Run with "pfc" to print the generated filter in
 * libseccomp's pseudo-filter-code, or "bpf" to dump raw cBPF to stdout.
 *
 *   ./allowlist_ls          install the filter and run the checks
 *   ./allowlist_ls pfc      print the pseudo filter code, do not install
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <sched.h>
#include <seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

#define CHECK(call)                                                          \
	do {                                                                 \
		int _rc = (call);                                            \
		if (_rc < 0) {                                               \
			fprintf(stderr, "%s: %s\n", #call, strerror(-_rc));  \
			goto fail;                                           \
		}                                                            \
	} while (0)

static scmp_filter_ctx build(void)
{
	/* Default: ERRNO(EPERM). Foreign-architecture syscalls: KILL_PROCESS
	 * (SCMP_FLTATR_ACT_BADARCH defaults to KILL; set explicitly). */
	scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ERRNO(EPERM));
	static const int allow[] = {
		SCMP_SYS(read), SCMP_SYS(write), SCMP_SYS(close), SCMP_SYS(exit),
		SCMP_SYS(exit_group), SCMP_SYS(rt_sigreturn), SCMP_SYS(brk),
		SCMP_SYS(mmap), SCMP_SYS(munmap), SCMP_SYS(fstat), SCMP_SYS(newfstatat),
		SCMP_SYS(getpid),
	};
	size_t i;

	if (!ctx)
		return NULL;
	CHECK(seccomp_attr_set(ctx, SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS));
	CHECK(seccomp_attr_set(ctx, SCMP_FLTATR_CTL_NNP, 1));
	for (i = 0; i < sizeof(allow) / sizeof(allow[0]); i++)
		CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow[i], 0));

	/* socket(): only AF_UNIX / AF_INET / AF_INET6. SCMP_A0 compares all
	 * 64 bits, so high garbage bits fail the equality -> default EPERM. */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1,
			       SCMP_A0(SCMP_CMP_EQ, AF_UNIX)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1,
			       SCMP_A0(SCMP_CMP_EQ, AF_INET)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(socket), 1,
			       SCMP_A0(SCMP_CMP_EQ, AF_INET6)));
	/* Specific errno for other families (more specific rule wins over default) */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EAFNOSUPPORT), SCMP_SYS(socket), 1,
			       SCMP_A0(SCMP_CMP_EQ, AF_NETLINK)));

	/* ioctl: everything except TIOCSTI. The cmd argument is an unsigned
	 * int: compare only the low 32 bits (SCMP_A1_32, libseccomp >= 2.5). */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(ioctl), 1,
			       SCMP_A1_32(SCMP_CMP_NE, TIOCSTI)));

	/* mprotect: allowed only if (prot & PROT_EXEC) == 0 (W^X); otherwise EACCES */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(mprotect), 1,
			       SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, 0)));
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(EACCES), SCMP_SYS(mprotect), 1,
			       SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, PROT_EXEC)));

	/* unshare(CLONE_NEWUSER) -> EPERM is the default already; clone3 -> ENOSYS */
	CHECK(seccomp_rule_add(ctx, SCMP_ACT_ERRNO(ENOSYS), SCMP_SYS(clone3), 0));
	return ctx;
fail:
	seccomp_release(ctx);
	return NULL;
}

int main(int argc, char **argv)
{
	scmp_filter_ctx ctx;
	const struct scmp_version *v = seccomp_version();
	int fd, rc = 0;

	printf("libseccomp runtime %u.%u.%u, API level %u\n", v->major, v->minor, v->micro,
	       seccomp_api_get());
	ctx = build();
	if (!ctx)
		return 1;
	if (argc > 1 && strcmp(argv[1], "pfc") == 0) {
		rc = seccomp_export_pfc(ctx, STDOUT_FILENO);
		seccomp_release(ctx);
		return rc < 0;
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	rc = seccomp_load(ctx);
	seccomp_release(ctx);
	if (rc < 0) {
		fprintf(stderr, "seccomp_load: %s\n", strerror(-rc));
		return 1;
	}
	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	printf("socket(AF_UNIX)    = %d %s\n", fd, fd >= 0 ? "ok" : strerror(errno));
	rc |= fd < 0;
	if (fd >= 0) close(fd);
	fd = socket(AF_NETLINK, SOCK_RAW, 0);
	printf("socket(AF_NETLINK) = %d (%s)\n", fd, strerror(errno));
	rc |= !(fd < 0 && errno == EAFNOSUPPORT);
	fd = socket(AF_PACKET, SOCK_RAW, 0);
	printf("socket(AF_PACKET)  = %d (%s)\n", fd, strerror(errno));
	rc |= !(fd < 0 && errno == EPERM);
	fd = open("/etc/hostname", O_RDONLY);
	printf("openat()           = %d (%s)\n", fd, strerror(errno));
	rc |= !(fd < 0 && errno == EPERM);
	{
		void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		int a = mprotect(p, 4096, PROT_READ);
		int b = mprotect(p, 4096, PROT_READ | PROT_EXEC);

		printf("mprotect(R)=%d mprotect(RX)=%d (%s)\n", a, b, strerror(errno));
		rc |= !(a == 0 && b < 0 && errno == EACCES);
	}
	fd = unshare(CLONE_NEWUSER);
	printf("unshare(NEWUSER)   = %d (%s)\n", fd, strerror(errno));
	rc |= !(fd < 0 && errno == EPERM);
	printf("%s\n", rc ? "RESULT: FAIL" : "RESULT: OK");
	return rc;
}
