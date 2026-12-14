/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Tracepoint for lab example 10. Out-of-tree pattern from
 * samples/trace_events/: TRACE_INCLUDE_PATH points at this directory and
 * the Makefile adds -I$(src) for the object that defines
 * CREATE_TRACE_POINTS.
 *
 * The operation is recorded as a number decoded by __print_symbolic():
 * __string()/__assign_str() would also work, but __assign_str() dropped
 * its second argument in 6.10, so a numeric field keeps this header
 * source-compatible across 6.x kernels.
 */
#undef TRACE_SYSTEM
#define TRACE_SYSTEM lks_audit

#if !defined(_LKS_AUDIT_TRACE_H) || defined(TRACE_HEADER_MULTI_READ)
#define _LKS_AUDIT_TRACE_H

#include <linux/tracepoint.h>

#define LKS_OP_STATUS	0
#define LKS_OP_RESET	1
#define LKS_OP_INVALID	2

TRACE_EVENT(lks_audit_op,
	TP_PROTO(unsigned int op, u32 uid, int result),
	TP_ARGS(op, uid, result),
	TP_STRUCT__entry(
		__field(unsigned int, op)
		__field(u32, uid)
		__field(int, result)
	),
	TP_fast_assign(
		__entry->op = op;
		__entry->uid = uid;
		__entry->result = result;
	),
	TP_printk("op=%s uid=%u result=%d",
		  __print_symbolic(__entry->op,
				   { LKS_OP_STATUS, "status" },
				   { LKS_OP_RESET, "reset" },
				   { LKS_OP_INVALID, "invalid" }),
		  __entry->uid, __entry->result)
);

#endif /* _LKS_AUDIT_TRACE_H */

#undef TRACE_INCLUDE_PATH
#define TRACE_INCLUDE_PATH .
#undef TRACE_INCLUDE_FILE
#define TRACE_INCLUDE_FILE lks_audit_trace
#include <trace/define_trace.h>
