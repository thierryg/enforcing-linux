// SPDX-License-Identifier: MIT
/*
 * drop_caps.c - drop capabilities with raw capset(2)/prctl(2), no libcap.
 *
 * Demonstrates, in order:
 *   1. entering an unprivileged user namespace to obtain a full capability
 *      set (skipped if the process already has CAP_SETPCAP, e.g. when it is
 *      started with `unshare -Ur`);
 *   2. PR_SET_KEEPCAPS and PR_SET_SECUREBITS (SECBIT_NOROOT +
 *      SECBIT_NO_CAP_AMBIENT_RAISE, both locked);
 *   3. shrinking the bounding set with PR_CAPBSET_DROP;
 *   4. shrinking permitted/effective/inheritable with capset(2);
 *   5. proving the drop is irreversible: chroot(2) now fails, capset(2)
 *      cannot re-add CAP_SYS_CHROOT, and an execve(2) as (namespace) uid 0
 *      does not regain anything because SECBIT_NOROOT is set.
 *
 * Kernel paths exercised: kernel/capability.c: SYSCALL_DEFINE2(capset)
 * -> security_capset() -> security/commoncap.c: cap_capset();
 * kernel/sys.c: prctl -> security_task_prctl() -> cap_task_prctl();
 * fs/exec.c -> cap_bprm_creds_from_file().
 */
#include "caps_common.h"

#include <sys/wait.h>

static const int keep = CAP_NET_BIND_SERVICE;

static void try_chroot(const char *when)
{
	/* fs/open.c: ksys_chroot -> ns_capable(current_user_ns(), CAP_SYS_CHROOT) */
	if (chroot("/") == 0)
		printf("  chroot(\"/\") %s: OK\n", when);
	else
		printf("  chroot(\"/\") %s: %s\n", when, strerror(errno));
}

static int report_mode(void)
{
	caps_report("after execve");
	try_chroot("after execve");
	return 0;
}

int main(int argc, char **argv)
{
	struct capsets s;
	int last = cap_last_cap();
	int sb;

	if (argc > 1 && strcmp(argv[1], "--report") == 0)
		return report_mode();

	if (!have_cap(CAP_SETPCAP)) {
		printf("no CAP_SETPCAP: entering a new user namespace\n");
		if (enter_userns(0) != 0)
			return EXIT_FAILURE;
	}
	caps_report("start");
	try_chroot("before drop");

	/* Step 2a: keep-caps (cleared again on execve, see prctl(2)). */
	if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) {
		perror("PR_SET_KEEPCAPS");
		return EXIT_FAILURE;
	}
	/* Step 2b: securebits. Needs CAP_SETPCAP; the *_LOCKED bits make the
	 * choice irreversible for this process and all descendants. */
	sb = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED |
	     SECBIT_NO_CAP_AMBIENT_RAISE | SECBIT_NO_CAP_AMBIENT_RAISE_LOCKED |
	     SECBIT_KEEP_CAPS;
	if (prctl(PR_SET_SECUREBITS, (unsigned long)sb, 0, 0, 0) != 0) {
		perror("PR_SET_SECUREBITS");
		return EXIT_FAILURE;
	}
	printf("securebits set to 0x%02x (NOROOT|NOROOT_LOCKED|"
	       "NO_CAP_AMBIENT_RAISE|..._LOCKED|KEEP_CAPS)\n",
	       prctl(PR_GET_SECUREBITS, 0, 0, 0, 0));
	/* Clearing a locked bit must now fail with EPERM. */
	if (prctl(PR_SET_SECUREBITS, 0UL, 0, 0, 0) != 0)
		printf("  clearing locked securebits: %s (expected)\n",
		       strerror(errno));

	/* Step 3: bounding set. Each drop is one prctl() call. */
	for (int c = 0; c <= last; c++) {
		if (c == keep)
			continue;
		if (prctl(PR_CAPBSET_DROP, (unsigned long)c, 0, 0, 0) != 0) {
			fprintf(stderr, "PR_CAPBSET_DROP %s: %s\n",
				cap_name(c), strerror(errno));
			return EXIT_FAILURE;
		}
	}
	printf("bounding set reduced to {%s}\n", cap_name(keep));

	/* Step 4: capset. New sets must be subsets of the old permitted set;
	 * the kernel (cap_capset) rejects anything else with EPERM. */
	s.eff = s.prm = cap_bit(keep);
	s.inh = 0;
	if (caps_set(&s) != 0) {
		perror("capset(drop)");
		return EXIT_FAILURE;
	}
	caps_report("after drop");
	try_chroot("after drop");

	/* Step 5: try to regain CAP_SYS_CHROOT. */
	s.eff = s.prm = cap_bit(keep) | cap_bit(CAP_SYS_CHROOT);
	if (caps_set(&s) != 0)
		printf("  capset(re-add sys_chroot): %s (expected)\n",
		       strerror(errno));
	else
		printf("  capset(re-add sys_chroot): unexpectedly succeeded!\n");

	/* Ambient raise is now forbidden by SECBIT_NO_CAP_AMBIENT_RAISE. */
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE,
		  (unsigned long)keep, 0, 0) != 0)
		printf("  PR_CAP_AMBIENT_RAISE: %s (expected)\n",
		       strerror(errno));

	/* Re-exec ourselves: uid is 0 in the namespace, but SECBIT_NOROOT
	 * stops cap_bprm_creds_from_file() from granting the root set. */
	fflush(stdout);
	execl("/proc/self/exe", argv[0], "--report", (char *)NULL);
	perror("execl");
	return EXIT_FAILURE;
}
