/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef CGROUP_EGRESS_H
#define CGROUP_EGRESS_H

enum cg_stat {
	CG_ALLOW_LIST = 0,
	CG_ALLOW_LOOPBACK,
	CG_ALLOW_NON_IP,
	CG_DENY,
	CG_STAT_MAX,
};

#endif
