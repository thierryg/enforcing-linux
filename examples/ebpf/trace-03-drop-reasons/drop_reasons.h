/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
#ifndef DROP_REASONS_H
#define DROP_REASONS_H

/* Upper bound for the histogram. enum skb_drop_reason has 97 values in 6.8
 * (SKB_DROP_REASON_MAX); subsystem-specific reasons (e.g. mac80211, OVS)
 * are encoded in the high 16 bits (SKB_DROP_REASON_SUBSYS_SHIFT, 6.5+) and
 * are folded into the last bucket. */
#define DROP_HIST_SLOTS 256

#endif
