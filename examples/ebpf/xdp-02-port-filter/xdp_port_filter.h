/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef XDP_PORT_FILTER_H
#define XDP_PORT_FILTER_H

/* Value bits of the per-port policy array (index = destination port). */
#define PORT_ALLOW_TCP	0x1
#define PORT_ALLOW_UDP	0x2

enum port_stat {
	PSTAT_PASS = 0,
	PSTAT_DROP_TCP,
	PSTAT_DROP_UDP,
	PSTAT_DROP_FRAG,
	PSTAT_PASS_NON_IP,
	PSTAT_MAX,
};

#endif
