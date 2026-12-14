// SPDX-License-Identifier: GPL-2.0
/*
 * Lab 14 - the same allowlist written with libseccomp (>= 2.4 for
 * SCMP_ACT_KILL_PROCESS and SCMP_FLTATR_CTL_LOG).
 *
 * Usage: seccomp_libseccomp [--log] [--pfc]
 *   --log  set SCMP_FLTATR_CTL_LOG (SECCOMP_FILTER_FLAG_LOG)
 *   --pfc  print the generated filter as pseudo filter code and exit
 *
 * libseccomp adds the architecture check itself (and the x32 check on
 * x86_64); SCMP_FLTATR_ACT_BADARCH selects what happens on a mismatch.
 */
#include <seccomp.h>

#include "demo_common.h"

static scmp_filter_ctx build(enum demo_mode mode, int log_flag, int *err)
{
	static const int allow[] = {
		SCMP_SYS(read), SCMP_SYS(close), SCMP_SYS(fstat),
		SCMP_SYS(newfstatat), SCMP_SYS(getpid), SCMP_SYS(rt_sigreturn),
		SCMP_SYS(exit), SCMP_SYS(exit_group),
	};
	uint32_t def = mode == MODE_KILL ? SCMP_ACT_KILL_PROCESS
					 : SCMP_ACT_ERRNO(EPERM);
	scmp_filter_ctx ctx;
	size_t i;

	ctx = seccomp_init(def);
	if (!ctx) {
		*err = -ENOMEM;
		return NULL;
	}
	*err = seccomp_attr_set(ctx, SCMP_FLTATR_ACT_BADARCH, SCMP_ACT_KILL_PROCESS);
	if (!*err && log_flag)
		*err = seccomp_attr_set(ctx, SCMP_FLTATR_CTL_LOG, 1);
	for (i = 0; !*err && i < sizeof(allow) / sizeof(allow[0]); i++) {
		/* __NR_SCMP_ERROR / negative pseudo numbers: skip on this arch. */
		if (allow[i] < 0)
			continue;
		*err = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, allow[i], 0);
	}
	if (!*err)
		*err = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 1,
					SCMP_A0(SCMP_CMP_EQ, 1));
	if (!*err)
		*err = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(write), 1,
					SCMP_A0(SCMP_CMP_EQ, 2));
	if (*err) {
		seccomp_release(ctx);
		return NULL;
	}
	return ctx;
}

static int install_filter(enum demo_mode mode, int log_flag)
{
	scmp_filter_ctx ctx;
	int err;

	ctx = build(mode, log_flag, &err);
	if (!ctx)
		return err;
	/* seccomp_load() sets PR_SET_NO_NEW_PRIVS (SCMP_FLTATR_CTL_NNP=1). */
	err = seccomp_load(ctx);
	seccomp_release(ctx);
	return err;
}

int main(int argc, char **argv)
{
	int log_flag = 0, pfc = 0, i, err;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--log") == 0)
			log_flag = 1;
		else if (strcmp(argv[i], "--pfc") == 0)
			pfc = 1;
	}
	if (pfc) {
		scmp_filter_ctx ctx = build(MODE_ERRNO, log_flag, &err);

		if (!ctx) {
			fprintf(stderr, "build: %s\n", strerror(-err));
			return EXIT_FAILURE;
		}
		err = seccomp_export_pfc(ctx, STDOUT_FILENO);
		seccomp_release(ctx);
		return err ? EXIT_FAILURE : EXIT_SUCCESS;
	}
	say("seccomp_libseccomp: libseccomp allowlist (%s)\n\n",
	    log_flag ? "SCMP_FLTATR_CTL_LOG" : "no log flag");
	return selftest(log_flag);
}
