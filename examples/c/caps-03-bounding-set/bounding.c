// SPDX-License-Identifier: MIT
/*
 * bounding.c - the per-thread capability bounding set (Linux 2.6.25+).
 *
 *   ./bounding            enumerate the bounding set of this process
 *                         (PR_CAPBSET_READ for 0..cap_last_cap and beyond),
 *                         then show that an unprivileged drop fails.
 *   ./bounding --demo     enter a user namespace (uid 0 there, full caps),
 *                         drop most capabilities from the bounding set and
 *                         re-exec: root's "all capabilities" at execve(2) is
 *                         really P(inheritable) | P(bounding), so the dropped
 *                         ones never come back. Also shows that capset(2)
 *                         refuses to add a non-bounded capability to the
 *                         inheritable set.
 *
 * Kernel: security/commoncap.c: cap_task_prctl() -> cap_prctl_drop()
 * (requires ns_capable(current_user_ns(), CAP_SETPCAP)),
 * cap_capset() (the "inheritable must stay within bounding" check),
 * handle_privileged_root() in cap_bprm_creds_from_file().
 */
#include "caps_common.h"

static int enumerate(const char *title)
{
	int last = cap_last_cap();
	int in = 0;

	printf("[%s] cap_last_cap=%d\n", title, last);
	for (int c = 0; c <= last; c++) {
		int r = prctl(PR_CAPBSET_READ, (unsigned long)c, 0, 0, 0);

		if (r < 0) {
			printf("  %2d %-20s error: %s\n", c, cap_name(c),
			       strerror(errno));
			continue;
		}
		in += r;
		if (r == 0)
			printf("  %2d %-20s NOT in bounding set\n", c,
			       cap_name(c));
	}
	printf("  %d of %d capabilities in the bounding set\n", in, last + 1);
	/* One past the last valid number must fail with EINVAL: this is how
	 * libcap probes the running kernel when cap_last_cap is absent. */
	if (prctl(PR_CAPBSET_READ, (unsigned long)last + 1, 0, 0, 0) < 0)
		printf("  PR_CAPBSET_READ(%d): %s (expected)\n", last + 1,
		       strerror(errno));
	return in;
}

static int demo(char *self)
{
	/* What we keep: a typical web-server bounding set. */
	const uint64_t keep = cap_bit(CAP_NET_BIND_SERVICE) |
			      cap_bit(CAP_SETUID) | cap_bit(CAP_SETGID);
	int last = cap_last_cap();
	struct capsets s;

	if (!have_cap(CAP_SETPCAP) && enter_userns(0) != 0)
		return EXIT_FAILURE;

	for (int c = 0; c <= last; c++) {
		if (keep & cap_bit(c))
			continue;
		if (prctl(PR_CAPBSET_DROP, (unsigned long)c, 0, 0, 0) != 0) {
			fprintf(stderr, "drop %s: %s\n", cap_name(c),
				strerror(errno));
			return EXIT_FAILURE;
		}
	}
	caps_report("userns root, bounding set reduced");
	printf("  (permitted/effective are NOT reduced by PR_CAPBSET_DROP)\n");

	/* capset: adding a non-bounded capability to inheritable -> EPERM. */
	if (caps_get(&s) != 0) {
		perror("capget");
		return EXIT_FAILURE;
	}
	s.inh = cap_bit(CAP_SYS_ADMIN);
	if (caps_set(&s) != 0)
		printf("  capset(inh=sys_admin): %s (expected)\n",
		       strerror(errno));

	fflush(stdout);
	execl("/proc/self/exe", self, "--after-exec", (char *)NULL);
	perror("execl");
	return EXIT_FAILURE;
}

int main(int argc, char **argv)
{
	if (argc > 1 && strcmp(argv[1], "--after-exec") == 0) {
		caps_report("after execve as userns uid 0");
		printf("  root regained only P(inh)|P(bnd)\n");
		return EXIT_SUCCESS;
	}
	if (argc > 1 && strcmp(argv[1], "--demo") == 0)
		return demo(argv[0]);

	enumerate("initial");
	if (prctl(PR_CAPBSET_DROP, (unsigned long)CAP_SYS_ADMIN, 0, 0, 0) != 0)
		printf("  unprivileged PR_CAPBSET_DROP(sys_admin): %s "
		       "(needs CAP_SETPCAP)\n", strerror(errno));
	return EXIT_SUCCESS;
}
