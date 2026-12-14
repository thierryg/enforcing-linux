/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef XDP_BLOCKLIST_H
#define XDP_BLOCKLIST_H

enum blocklist_stat {
	STAT_PASS = 0,
	STAT_DROP_V4,
	STAT_DROP_V6,
	STAT_MALFORMED,
	STAT_MAX,
};

enum blocklist_reason {
	REASON_BLOCKED_V4 = 1,
	REASON_BLOCKED_V6 = 2,
	REASON_MALFORMED = 3,
};

#define BLOCKLIST_MAX_ENTRIES 65536

#endif
