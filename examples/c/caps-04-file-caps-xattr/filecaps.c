// SPDX-License-Identifier: MIT
/*
 * filecaps.c - decode the security.capability extended attribute.
 *
 *   ./filecaps FILE...          read-only: print revision (v1/v2/v3), the
 *                               effective flag, permitted and inheritable
 *                               masks and, for v3, the namespace root uid.
 *   ./filecaps --set-userns F   opt-in write test on a file YOU own: enter a
 *                               user namespace, write a v2 blob granting
 *                               cap_net_raw+ep, and show that the kernel
 *                               stored it as v3 with rootid = your host uid
 *                               (security/commoncap.c: cap_convert_nscap()).
 *
 * On-disk layout (include/uapi/linux/capability.h), all little endian:
 *   v1 (2.6.24, 12 bytes): magic_etc, permitted, inheritable  (caps 0..31)
 *   v2 (2.6.25, 20 bytes): magic_etc, {permitted, inheritable} x 2
 *   v3 (4.14,   24 bytes): v2 + rootid
 * magic_etc = revision (top byte) | VFS_CAP_FLAGS_EFFECTIVE (bit 0).
 * The kernel reads it in security/commoncap.c: get_vfs_caps_from_disk().
 */
#include "caps_common.h"

#include <endian.h>
#include <sys/xattr.h>

#define XATTR_NAME_CAPS "security.capability"

static void print_set(const char *label, uint64_t m)
{
	int first = 1;

	printf("    %-12s 0x%016" PRIx64 " ", label, m);
	if (!m) {
		printf("(none)\n");
		return;
	}
	for (int c = 0; c < CAPS_MAX; c++)
		if (m & cap_bit(c)) {
			printf("%s%s", first ? "" : ",", cap_name(c));
			first = 0;
		}
	printf("\n");
}

static int decode(const char *path)
{
	uint32_t raw[6] = { 0 };
	ssize_t n = getxattr(path, XATTR_NAME_CAPS, raw, sizeof(raw));
	uint32_t magic, rev;
	uint64_t prm, inh;

	printf("%s:\n", path);
	if (n < 0) {
		if (errno == ENODATA)
			printf("    no file capabilities\n");
		else
			printf("    getxattr: %s\n", strerror(errno));
		return errno == ENODATA ? 0 : -1;
	}
	magic = le32toh(raw[0]);
	rev = magic & VFS_CAP_REVISION_MASK;
	switch (rev) {
	case VFS_CAP_REVISION_1:
		if ((size_t)n != XATTR_CAPS_SZ_1)
			goto bad;
		prm = le32toh(raw[1]);
		inh = le32toh(raw[2]);
		printf("    revision     1 (%zd bytes, caps 0..31 only)\n", n);
		break;
	case VFS_CAP_REVISION_2:
	case VFS_CAP_REVISION_3:
		if ((size_t)n != (rev == VFS_CAP_REVISION_2 ? XATTR_CAPS_SZ_2
						     : XATTR_CAPS_SZ_3))
			goto bad;
		prm = (uint64_t)le32toh(raw[3]) << 32 | le32toh(raw[1]);
		inh = (uint64_t)le32toh(raw[4]) << 32 | le32toh(raw[2]);
		printf("    revision     %u (%zd bytes)\n", rev >> 24, n);
		break;
	default:
		goto bad;
	}
	printf("    effective    %s\n",
	       (magic & VFS_CAP_FLAGS_EFFECTIVE) ? "yes (capability-dumb binary)"
						  : "no (capability-aware binary)");
	print_set("permitted", prm);
	print_set("inheritable", inh);
	if (rev == VFS_CAP_REVISION_3)
		printf("    rootid       %u (host uid that is root of the owning "
		       "user namespace)\n", le32toh(raw[5]));
	return 0;
bad:
	printf("    malformed xattr: %zd bytes, magic 0x%08x\n", n, magic);
	return -1;
}

static int set_in_userns(const char *path)
{
	/* A v2 blob: cap_net_raw in permitted, effective flag set. */
	uint32_t v2[5] = {
		htole32(VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE),
		htole32((uint32_t)cap_bit(CAP_NET_RAW)), 0, 0, 0 };
	uid_t host_uid = getuid();

	printf("host uid %u writes a v2 cap_net_raw+ep xattr from inside a "
	       "new user namespace\n", (unsigned)host_uid);
	if (enter_userns(0) != 0)
		return -1;
	if (setxattr(path, XATTR_NAME_CAPS, v2, sizeof(v2), 0) != 0) {
		perror("setxattr");
		return -1;
	}
	printf("inside the namespace the kernel presents:\n");
	return decode(path);
}

int main(int argc, char **argv)
{
	int rc = 0;

	if (argc == 3 && strcmp(argv[1], "--set-userns") == 0)
		return set_in_userns(argv[2]) ? EXIT_FAILURE : EXIT_SUCCESS;
	if (argc < 2) {
		fprintf(stderr, "usage: %s FILE... | --set-userns FILE\n",
			argv[0]);
		return 2;
	}
	for (int i = 1; i < argc; i++)
		rc |= decode(argv[i]);
	return rc ? EXIT_FAILURE : EXIT_SUCCESS;
}
