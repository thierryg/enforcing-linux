// SPDX-License-Identifier: MIT
/*
 * lks-procstatus — decode the security-relevant fields of /proc/<pid>/status.
 *
 * Prints the effective/permitted/inheritable/bounding/ambient capability sets
 * (by name), NoNewPrivs, Seccomp mode and filter count, and the Speculation_Store_Bypass
 * / SpeculationIndirectBranch lines when present. Read-only; no privileges needed for
 * the caller's own process (default: self). Reading another user's process may require
 * ptrace access (Yama ptrace_scope, hidepid).
 *
 * Usage: lks-procstatus [--json] [PID]
 * Exit:  0 ok, 3 usage error, 4 cannot read the status file.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Capability names indexed by number (include/uapi/linux/capability.h, up to 40 = CAP_CHECKPOINT_RESTORE). */
static const char *const cap_names[] = {
	"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid",
	"setpcap", "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw",
	"ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct",
	"sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod",
	"lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
	"wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore",
};
#define NCAPS (sizeof(cap_names) / sizeof(cap_names[0]))

struct status {
	uint64_t cap[5]; /* Inh Prm Eff Bnd Amb */
	int have_cap[5];
	long nnp, seccomp, seccomp_filters;
	char ssb[128], ib[128];
};

static const char *const cap_keys[5] = { "CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:" };
static const char *const cap_labels[5] = { "inheritable", "permitted", "effective", "bounding", "ambient" };

static void chomp_copy(char *dst, size_t n, const char *src)
{
	while (*src == ' ' || *src == '\t')
		src++;
	snprintf(dst, n, "%s", src);
	dst[strcspn(dst, "\n")] = '\0';
}

static int parse(FILE *f, struct status *st)
{
	char line[512];

	memset(st, 0, sizeof(*st));
	st->nnp = st->seccomp = st->seccomp_filters = -1;
	while (fgets(line, sizeof(line), f)) {
		for (int i = 0; i < 5; i++) {
			size_t kl = strlen(cap_keys[i]);

			if (strncmp(line, cap_keys[i], kl) == 0) {
				errno = 0;
				st->cap[i] = strtoull(line + kl, NULL, 16);
				st->have_cap[i] = (errno == 0);
			}
		}
		if (strncmp(line, "NoNewPrivs:", 11) == 0)
			st->nnp = strtol(line + 11, NULL, 10);
		else if (strncmp(line, "Seccomp:", 8) == 0)
			st->seccomp = strtol(line + 8, NULL, 10);
		else if (strncmp(line, "Seccomp_filters:", 16) == 0)
			st->seccomp_filters = strtol(line + 16, NULL, 10);
		else if (strncmp(line, "Speculation_Store_Bypass:", 25) == 0)
			chomp_copy(st->ssb, sizeof(st->ssb), line + 25);
		else if (strncmp(line, "SpeculationIndirectBranch:", 26) == 0)
			chomp_copy(st->ib, sizeof(st->ib), line + 26);
	}
	return ferror(f) ? -1 : 0;
}

static const char *seccomp_mode(long m)
{
	switch (m) {
	case 0: return "disabled";
	case 1: return "strict";
	case 2: return "filter";
	default: return "unknown";
	}
}

static void print_caps(uint64_t v, int json)
{
	int first = 1;

	for (unsigned int b = 0; b < 64; b++) {
		if (!(v & (UINT64_C(1) << b)))
			continue;
		if (json)
			printf("%s\"", first ? "" : ",");
		else
			printf("%s", first ? "" : ",");
		if (b < NCAPS)
			printf("cap_%s", cap_names[b]);
		else
			printf("cap_%u", b);
		if (json)
			printf("\"");
		first = 0;
	}
	if (first && !json)
		printf("(none)");
}

int main(int argc, char **argv)
{
	int json = 0;
	const char *pid = "self";
	char path[64];
	struct status st;
	FILE *f;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--json") == 0) {
			json = 1;
		} else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
			printf("Usage: %s [--json] [PID]\n", argv[0]);
			return 0;
		} else if (argv[i][0] != '-' && strspn(argv[i], "0123456789") == strlen(argv[i])) {
			pid = argv[i];
		} else {
			fprintf(stderr, "Usage: %s [--json] [PID]\n", argv[0]);
			return 3;
		}
	}
	if (snprintf(path, sizeof(path), "/proc/%s/status", pid) >= (int)sizeof(path)) {
		fprintf(stderr, "lks-procstatus: pid too long\n");
		return 3;
	}
	f = fopen(path, "re");
	if (!f) {
		fprintf(stderr, "lks-procstatus: %s: %s\n", path, strerror(errno));
		return 4;
	}
	if (parse(f, &st) != 0) {
		fprintf(stderr, "lks-procstatus: read error on %s\n", path);
		fclose(f);
		return 4;
	}
	fclose(f);

	if (json) {
		printf("{\"pid\":\"%s\"", pid);
		for (int i = 0; i < 5; i++) {
			if (!st.have_cap[i])
				continue;
			printf(",\"cap_%s\":{\"hex\":\"%016" PRIx64 "\",\"names\":[", cap_labels[i], st.cap[i]);
			print_caps(st.cap[i], 1);
			printf("]}");
		}
		printf(",\"no_new_privs\":%ld,\"seccomp\":\"%s\",\"seccomp_filters\":%ld",
		       st.nnp, seccomp_mode(st.seccomp), st.seccomp_filters);
		printf(",\"speculation_store_bypass\":\"%s\",\"speculation_indirect_branch\":\"%s\"}\n", st.ssb, st.ib);
	} else {
		printf("pid: %s\n", pid);
		for (int i = 0; i < 5; i++) {
			if (!st.have_cap[i])
				continue;
			printf("%-12s %016" PRIx64 " ", cap_labels[i], st.cap[i]);
			print_caps(st.cap[i], 0);
			printf("\n");
		}
		printf("no_new_privs %ld\nseccomp      %s (%ld filters)\n", st.nnp, seccomp_mode(st.seccomp),
		       st.seccomp_filters);
		if (st.ssb[0])
			printf("spec_store_bypass %s\n", st.ssb);
		if (st.ib[0])
			printf("spec_indirect_branch %s\n", st.ib);
	}
	return 0;
}
