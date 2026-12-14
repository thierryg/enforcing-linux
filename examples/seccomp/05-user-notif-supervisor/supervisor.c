// SPDX-License-Identifier: MIT
/*
 * supervisor.c - SECCOMP_RET_USER_NOTIF: a user-space supervisor that decides
 * on (or performs) system calls on behalf of a sandboxed target.
 *
 * Timeline
 *   1. fork(). The child (target) sets no_new_privs and installs a filter
 *      with SECCOMP_FILTER_FLAG_NEW_LISTENER (5.0) that returns
 *      SECCOMP_RET_USER_NOTIF for openat(2), mkdir(2) and mkdirat(2).
 *      seccomp() returns a listener fd, which the child passes to the parent
 *      over a socketpair (SCM_RIGHTS) and then closes.
 *   2. The parent (supervisor) loops: poll() -> SECCOMP_IOCTL_NOTIF_RECV ->
 *      read the path argument from /proc/<pid>/mem -> SECCOMP_IOCTL_NOTIF_ID_VALID
 *      -> decide -> SECCOMP_IOCTL_NOTIF_SEND or SECCOMP_IOCTL_NOTIF_ADDFD.
 *
 * Policy implemented by the supervisor
 *   openat("/virtual/hello")   emulated: a memfd with synthetic content is
 *                              injected into the target with
 *                              SECCOMP_IOCTL_NOTIF_ADDFD + SECCOMP_ADDFD_FLAG_SEND
 *                              (5.14), which installs the fd AND completes the
 *                              syscall atomically, returning the new fd number.
 *   openat(other path)         SECCOMP_USER_NOTIF_FLAG_CONTINUE (5.5): the kernel
 *                              runs the syscall itself. Only safe as "I do not
 *                              care" - never as an allow decision (TOCTOU).
 *   mkdir/mkdirat(absolute path under BASE)  emulated: the SUPERVISOR calls
 *                              mkdir() with the copy of the path it read, so a
 *                              racing thread in the target cannot change what
 *                              is acted on.
 *   mkdir/mkdirat(anything else) denied with EPERM.
 *
 * Kernel reference: kernel/seccomp.c: seccomp_do_user_notification(),
 * seccomp_notify_recv(), seccomp_notify_send(), seccomp_notify_addfd(),
 * seccomp_notify_id_valid(), seccomp_notify_poll(); seccomp_unotify(2) (man-pages 6.x).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "seccomp_bpf.h"

#define VIRTUAL_PATH "/virtual/hello"
#define VIRTUAL_TEXT "hello from the supervisor (injected with SECCOMP_IOCTL_NOTIF_ADDFD)\n"

static char base_dir[PATH_MAX];

/* ------------------------------------------------------------------------ */
/* fd passing                                                               */
/* ------------------------------------------------------------------------ */
static int send_fd(int sock, int fd)
{
	char dummy = 'F';
	struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
			      .msg_control = u.buf, .msg_controllen = sizeof(u.buf) };
	struct cmsghdr *c = CMSG_FIRSTHDR(&msg);

	memset(u.buf, 0, sizeof(u.buf));
	c->cmsg_level = SOL_SOCKET;
	c->cmsg_type = SCM_RIGHTS;
	c->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(c), &fd, sizeof(int));
	return sendmsg(sock, &msg, 0) == 1 ? 0 : -1;
}

static int recv_fd(int sock)
{
	char dummy;
	struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
	union {
		char buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	} u;
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
			      .msg_control = u.buf, .msg_controllen = sizeof(u.buf) };
	struct cmsghdr *c;
	int fd;

	if (recvmsg(sock, &msg, MSG_CMSG_CLOEXEC) != 1)
		return -1;
	c = CMSG_FIRSTHDR(&msg);
	if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
		return -1;
	memcpy(&fd, CMSG_DATA(c), sizeof(int));
	return fd;
}

/* ------------------------------------------------------------------------ */
/* target                                                                   */
/* ------------------------------------------------------------------------ */
static int install_notify_filter(void)
{
	struct sock_filter f[] = {
		SB_VALIDATE_ARCH(SECCOMP_RET_KILL_PROCESS),
		SB_LOAD_NR,
		SB_REJECT_X32(SECCOMP_RET_KILL_PROCESS),
		SB_ACTION(__NR_openat, SECCOMP_RET_USER_NOTIF),
#ifdef __NR_mkdir
		SB_ACTION(__NR_mkdir, SECCOMP_RET_USER_NOTIF),
#endif
		SB_ACTION(__NR_mkdirat, SECCOMP_RET_USER_NOTIF),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	int fd;

	/* WAIT_KILLABLE_RECV (5.19): once the supervisor has received the
	 * notification, only fatal signals interrupt the wait, so a signal
	 * does not make the target restart a syscall the supervisor is
	 * already emulating. Fall back if the kernel is older. */
	fd = sb_install(f, (unsigned short)SB_ARRAY_SIZE(f),
			SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV);
	if (fd < 0 && errno == EINVAL)
		fd = sb_install(f, (unsigned short)SB_ARRAY_SIZE(f),
				SECCOMP_FILTER_FLAG_NEW_LISTENER);
	return fd;
}

static int target(int sock)
{
	char path[PATH_MAX], buf[256];
	int lfd, fd;
	ssize_t n;
	int rc = 0;

	lfd = install_notify_filter();
	if (lfd < 0) {
		perror("target: seccomp(NEW_LISTENER)");
		return 1;
	}
	if (send_fd(sock, lfd) != 0) {
		perror("target: send_fd");
		return 1;
	}
	close(lfd);   /* the target must not keep its own listener */
	close(sock);

	/* 1. a path that does not exist on disk */
	fd = open(VIRTUAL_PATH, O_RDONLY);
	if (fd < 0) {
		printf("[target] open(%s) failed: %s\n", VIRTUAL_PATH, strerror(errno));
		rc = 1;
	} else {
		n = read(fd, buf, sizeof(buf) - 1);
		buf[n > 0 ? n : 0] = '\0';
		printf("[target] open(%s) = fd %d, read: %s", VIRTUAL_PATH, fd, buf);
		close(fd);
	}

	/* 2. a real file: the supervisor answers CONTINUE */
	fd = open("/etc/hostname", O_RDONLY);
	printf("[target] open(/etc/hostname) = %d%s\n", fd, fd < 0 ? " (failed)" : "");
	if (fd < 0)
		rc = 1;
	else
		close(fd);

	/* 3. mkdir inside BASE: emulated by the supervisor */
	snprintf(path, sizeof(path), "%s/allowed", base_dir);
	if (mkdir(path, 0700) == 0) {
		printf("[target] mkdir(%s) = 0\n", path);
	} else {
		printf("[target] mkdir(%s) failed: %s\n", path, strerror(errno));
		rc = 1;
	}

	/* 4. mkdir outside BASE: denied */
	if (mkdir("/tmp/seccomp-notif-denied", 0700) == 0) {
		printf("[target] mkdir(/tmp/seccomp-notif-denied) = 0  UNEXPECTED\n");
		rmdir("/tmp/seccomp-notif-denied");
		rc = 1;
	} else {
		printf("[target] mkdir(/tmp/seccomp-notif-denied) failed: %s (expected EPERM)\n",
		       strerror(errno));
		if (errno != EPERM)
			rc = 1;
	}
	return rc;
}

/* ------------------------------------------------------------------------ */
/* supervisor                                                               */
/* ------------------------------------------------------------------------ */
/* Read a NUL-terminated string from the target. pread on /proc/pid/mem needs
 * PTRACE_MODE_ATTACH_FSCREDS; as the target's parent we pass Yama scope 1. */
static int read_target_string(pid_t pid, uint64_t addr, char *out, size_t len)
{
	char p[64];
	ssize_t n;
	int fd;

	snprintf(p, sizeof(p), "/proc/%d/mem", pid);
	fd = open(p, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -1;
	n = pread(fd, out, len - 1, (off_t)addr);
	close(fd);
	if (n <= 0)
		return -1;
	out[n] = '\0';
	if (strnlen(out, (size_t)n) == (size_t)n)   /* not terminated within len */
		return -1;
	return 0;
}

static int path_under_base(const char *path)
{
	size_t bl = strlen(base_dir);

	if (path[0] != '/' || strstr(path, "/../") || strstr(path, "/./"))
		return 0;
	return strncmp(path, base_dir, bl) == 0 && path[bl] == '/' && path[bl + 1] != '\0';
}

static int inject_virtual_file(int lfd, uint64_t id)
{
	struct seccomp_notif_addfd addfd;
	int mfd, r;

	mfd = memfd_create("virtual-hello", MFD_CLOEXEC);
	if (mfd < 0)
		return -errno;
	if (write(mfd, VIRTUAL_TEXT, sizeof(VIRTUAL_TEXT) - 1) < 0 ||
	    lseek(mfd, 0, SEEK_SET) < 0) {
		r = -errno;
		close(mfd);
		return r;
	}
	memset(&addfd, 0, sizeof(addfd));
	addfd.id = id;
	addfd.srcfd = (uint32_t)mfd;
	addfd.newfd = 0;
	addfd.newfd_flags = O_CLOEXEC;
	addfd.flags = SECCOMP_ADDFD_FLAG_SEND;
	r = ioctl(lfd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
	close(mfd);
	if (r < 0)
		return -errno;
	printf("[super]  ADDFD|SEND injected memfd as target fd %d (syscall completed)\n", r);
	return 1;   /* response already sent by the kernel */
}

static int supervise(int lfd, pid_t child)
{
	struct seccomp_notif_sizes sizes;
	struct seccomp_notif *req;
	struct seccomp_notif_resp *resp;
	char path[PATH_MAX];
	int handled = 0;

	if (sb_seccomp(SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0) {
		perror("SECCOMP_GET_NOTIF_SIZES");
		return -1;
	}
	/* Allocate what the KERNEL says, which may exceed our headers. */
	req = calloc(1, sizes.seccomp_notif > sizeof(*req) ? sizes.seccomp_notif : sizeof(*req));
	resp = calloc(1, sizes.seccomp_notif_resp > sizeof(*resp) ? sizes.seccomp_notif_resp
								   : sizeof(*resp));
	if (!req || !resp) {
		free(req);
		free(resp);
		return -1;
	}
	printf("[super]  kernel sizes: seccomp_notif=%u resp=%u data=%u\n",
	       sizes.seccomp_notif, sizes.seccomp_notif_resp, sizes.seccomp_data);

	{
		/* 6.6+: hint that supervisor and target run synchronously, so the
		 * kernel wakes the peer on the same CPU. Optional.
		 * NOTE: although the ioctl number is declared _IOW(4, __u64), the
		 * kernel (seccomp_notify_set_flags()) takes the flags BY VALUE in
		 * the ioctl argument, not through a pointer. */
		if (ioctl(lfd, SECCOMP_IOCTL_NOTIF_SET_FLAGS,
			  (unsigned long)SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP) == 0)
			printf("[super]  SECCOMP_IOCTL_NOTIF_SET_FLAGS(SYNC_WAKE_UP) ok\n");
		else
			printf("[super]  SECCOMP_IOCTL_NOTIF_SET_FLAGS unsupported: %s\n",
			       strerror(errno));
	}

	for (;;) {
		struct pollfd pfd = { .fd = lfd, .events = POLLIN };
		uint64_t parg;
		int nr, r;

		if (poll(&pfd, 1, 5000) <= 0) {
			fprintf(stderr, "[super]  poll timeout/error\n");
			break;
		}
		if (pfd.revents & POLLHUP && !(pfd.revents & POLLIN)) {
			printf("[super]  POLLHUP: no task uses the filter any more\n");
			break;
		}
		memset(req, 0, sizes.seccomp_notif);       /* RECV requires zeroed input */
		if (ioctl(lfd, SECCOMP_IOCTL_NOTIF_RECV, req) != 0) {
			if (errno == EINTR || errno == ENOENT)
				continue;  /* ENOENT: target died before we received */
			perror("SECCOMP_IOCTL_NOTIF_RECV");
			break;
		}
		memset(resp, 0, sizes.seccomp_notif_resp);
		resp->id = req->id;
		nr = req->data.nr;
		parg = (nr == __NR_openat || nr == __NR_mkdirat) ? req->data.args[1]
								  : req->data.args[0];

		if (read_target_string((pid_t)req->pid, parg, path, sizeof(path)) != 0) {
			resp->error = -EPERM;
			goto send;
		}
		/* The pid may have died and been reused between RECV and the
		 * /proc read: confirm the notification is still alive. */
		if (ioctl(lfd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req->id) != 0) {
			printf("[super]  id %llu no longer valid, dropping\n",
			       (unsigned long long)req->id);
			continue;
		}
		printf("[super]  notif id=%llu pid=%u nr=%d path=\"%s\"\n",
		       (unsigned long long)req->id, req->pid, nr, path);

		if (nr == __NR_openat) {
			if (strcmp(path, VIRTUAL_PATH) == 0) {
				r = inject_virtual_file(lfd, req->id);
				if (r == 1) {
					handled++;
					continue;
				}
				resp->error = r;
			} else {
				printf("[super]  -> CONTINUE (kernel performs it; NOT a security decision)\n");
				resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
			}
		} else {   /* mkdir / mkdirat */
			int dirfd_ok = nr != __NR_mkdirat || (int)req->data.args[0] == AT_FDCWD;
			mode_t mode = (mode_t)(nr == __NR_mkdirat ? req->data.args[2]
								    : req->data.args[1]);

			if (dirfd_ok && path_under_base(path)) {
				/* emulate with OUR copy of the path */
				r = mkdir(path, mode & 0777);
				resp->error = r == 0 ? 0 : -errno;
				resp->val = 0;
				printf("[super]  -> emulated mkdir: %s\n",
				       r == 0 ? "done" : strerror(errno));
			} else {
				printf("[super]  -> deny EPERM (outside %s)\n", base_dir);
				resp->error = -EPERM;
			}
		}
send:
		if (ioctl(lfd, SECCOMP_IOCTL_NOTIF_SEND, resp) != 0) {
			/* ENOENT: target was killed while we decided */
			if (errno != ENOENT)
				perror("SECCOMP_IOCTL_NOTIF_SEND");
		}
		handled++;
	}
	(void)child;
	free(req);
	free(resp);
	return handled;
}

int main(void)
{
	char tmpl[] = "/tmp/seccomp-notif-XXXXXX";
	char sub[PATH_MAX];
	int sv[2], lfd, st, handled, rc = 0;
	pid_t pid;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (!mkdtemp(tmpl)) {
		perror("mkdtemp");
		return 1;
	}
	snprintf(base_dir, sizeof(base_dir), "%s", tmpl);
	printf("[super]  BASE=%s\n", base_dir);

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
		perror("socketpair");
		return 1;
	}
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		close(sv[0]);
		_exit(target(sv[1]));
	}
	close(sv[1]);
	lfd = recv_fd(sv[0]);
	close(sv[0]);
	if (lfd < 0) {
		perror("recv_fd");
		kill(pid, SIGKILL);
		waitpid(pid, NULL, 0);
		return 1;
	}
	handled = supervise(lfd, pid);
	close(lfd);
	if (waitpid(pid, &st, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	printf("[super]  handled %d notification(s); target exit status %d\n", handled,
	       WIFEXITED(st) ? WEXITSTATUS(st) : -1);
	rc = !(WIFEXITED(st) && WEXITSTATUS(st) == 0 && handled >= 4);

	/* cleanup */
	snprintf(sub, sizeof(sub), "%s/allowed", base_dir);
	rmdir(sub);
	if (rmdir(base_dir) != 0)
		perror("rmdir BASE");
	printf("%s\n", rc ? "RESULT: FAIL" : "RESULT: OK");
	return rc;
}
