/* SPDX-License-Identifier: MIT */
/*
 * seccomp_bpf.h - tiny helpers for hand-written classic-BPF seccomp filters.
 *
 * No libseccomp dependency. Everything here maps 1:1 to the kernel UAPI in
 * <linux/seccomp.h>, <linux/filter.h> and <linux/audit.h>.
 *
 * Kernel reference: kernel/seccomp.c (seccomp_check_filter(),
 * seccomp_run_filters(), __seccomp_filter()), Documentation/userspace-api/
 * seccomp_filter.rst, seccomp(2), seccomp_unotify(2).
 *
 * The build host (Ubuntu 22.04) ships linux-libc-dev UAPI headers that are
 * older than the running 6.8 kernel, so constants added after 5.15 are
 * provided below as fallbacks. Their values were checked against
 * include/uapi/linux/seccomp.h of the 6.8 kernel headers.
 */
#ifndef SECCOMP_BPF_H
#define SECCOMP_BPF_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

/* ---- Fallbacks for UAPI constants newer than the libc headers ---------- */
#ifndef SECCOMP_GET_NOTIF_SIZES                 /* 5.0 */
#define SECCOMP_GET_NOTIF_SIZES 3
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER        /* 5.0 */
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC_ESRCH         /* 5.7 */
#define SECCOMP_FILTER_FLAG_TSYNC_ESRCH (1UL << 4)
#endif
#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV  /* 5.19 */
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE        /* 5.5 */
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef SECCOMP_ADDFD_FLAG_SETFD                /* 5.9 */
#define SECCOMP_ADDFD_FLAG_SETFD (1UL << 0)
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND                 /* 5.14 */
#define SECCOMP_ADDFD_FLAG_SEND (1UL << 1)
#endif
#ifndef SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP      /* 6.6 */
#define SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP (1UL << 0)
#endif
#ifndef SECCOMP_IOCTL_NOTIF_SET_FLAGS           /* 6.6 */
#define SECCOMP_IOCTL_NOTIF_SET_FLAGS SECCOMP_IOW(4, __u64)
#endif

/* ---- Native architecture of this build --------------------------------- */
#if defined(__x86_64__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_X86_64
#  ifndef __X32_SYSCALL_BIT
#    define __X32_SYSCALL_BIT 0x40000000U
#  endif
#elif defined(__aarch64__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__i386__)
#  define SB_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__riscv) && __riscv_xlen == 64
#  define SB_AUDIT_ARCH AUDIT_ARCH_RISCV64
#else
#  error "add the AUDIT_ARCH_* value for this architecture"
#endif

/* ---- Offsets into struct seccomp_data ----------------------------------- */
#define SB_NR_OFF     (offsetof(struct seccomp_data, nr))
#define SB_ARCH_OFF   (offsetof(struct seccomp_data, arch))
#define SB_IP_OFF     (offsetof(struct seccomp_data, instruction_pointer))
#define SB_ARG_OFF(i) (offsetof(struct seccomp_data, args[(i)]))

/* The low 32-bit word of a 64-bit argument. seccomp_data is in host byte
 * order; cBPF loads are 32-bit, so a 64-bit argument needs two loads. */
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#  define SB_ARG_LO(i) (SB_ARG_OFF(i))
#  define SB_ARG_HI(i) (SB_ARG_OFF(i) + sizeof(uint32_t))
#else
#  define SB_ARG_LO(i) (SB_ARG_OFF(i) + sizeof(uint32_t))
#  define SB_ARG_HI(i) (SB_ARG_OFF(i))
#endif

/* ---- Instruction macros ------------------------------------------------- */
/* Kill the whole process if the syscall was made through a foreign ABI
 * (for example int $0x80 / i386 on x86_64). Must be the first check. */
#define SB_VALIDATE_ARCH(action)                                          \
	BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_ARCH_OFF),                  \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SB_AUDIT_ARCH, 1, 0),          \
	BPF_STMT(BPF_RET | BPF_K, (action))

#define SB_LOAD_NR BPF_STMT(BPF_LD | BPF_W | BPF_ABS, SB_NR_OFF)

#if defined(__x86_64__)
/* x32 system calls share AUDIT_ARCH_X86_64 and are distinguished only by
 * bit 30 of the syscall number. Reject them explicitly (A must hold nr). */
#  define SB_REJECT_X32(action)                                            \
	BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1),     \
	BPF_STMT(BPF_RET | BPF_K, (action))
#else
#  define SB_REJECT_X32(action)                                            \
	BPF_JUMP(BPF_JMP | BPF_JA, 0, 0, 0)  /* no-op */
#endif

/* If A == nr, return ALLOW; otherwise fall through. */
#define SB_ALLOW(nr)                                                      \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1),                  \
	BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

/* If A == nr, return the given action; otherwise fall through. */
#define SB_ACTION(nr, action)                                             \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1),                  \
	BPF_STMT(BPF_RET | BPF_K, (action))

#define SB_ERRNO(e) (SECCOMP_RET_ERRNO | ((e) & SECCOMP_RET_DATA))

#define SB_ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

/* glibc 2.35 has no seccomp() wrapper. */
static inline int sb_seccomp(unsigned int op, unsigned int flags, void *args)
{
	return (int)syscall(SYS_seccomp, op, flags, args);
}

/* Install a filter. Sets no_new_privs first, which is what allows an
 * unprivileged (no CAP_SYS_ADMIN in the user namespace) caller to do it. */
static inline int sb_install(struct sock_filter *insns, unsigned short len,
			     unsigned int flags)
{
	struct sock_fprog prog = { .len = len, .filter = insns };

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return -1;
	return sb_seccomp(SECCOMP_SET_MODE_FILTER, flags, &prog);
}

#endif /* SECCOMP_BPF_H */
