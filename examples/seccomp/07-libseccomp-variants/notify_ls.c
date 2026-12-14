// SPDX-License-Identifier: MIT
/*
 * notify_ls.c - libseccomp (>= 2.5, API level >= 5) user-notification
 * equivalent of ../05-user-notif-supervisor, reduced to mkdir policing.
 *
 * The target forks, loads a filter with SCMP_ACT_NOTIFY for mkdir/mkdirat,
 * passes seccomp_notify_fd() to the parent over SCM_RIGHTS. The parent uses
 * seccomp_notify_alloc/receive/id_valid/respond and denies every mkdir with
 * EACCES (a deliberately distinctive errno).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <seccomp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int send_fd(int s, int fd)
{
	char c = 'F', buf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &c, 1 };
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf,
			    .msg_controllen = sizeof(buf) };
	struct cmsghdr *h;

	memset(buf, 0, sizeof(buf));
	h = CMSG_FIRSTHDR(&m);
	h->cmsg_level = SOL_SOCKET;
	h->cmsg_type = SCM_RIGHTS;
	h->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(h), &fd, sizeof(int));
	return sendmsg(s, &m, 0) == 1 ? 0 : -1;
}

static int recv_fd(int s)
{
	char c, buf[CMSG_SPACE(sizeof(int))];
	struct iovec iov = { &c, 1 };
	struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = buf,
			    .msg_controllen = sizeof(buf) };
	struct cmsghdr *h;
	int fd;

	if (recvmsg(s, &m, MSG_CMSG_CLOEXEC) != 1)
		return -1;
	h = CMSG_FIRSTHDR(&m);
	if (!h || h->cmsg_type != SCM_RIGHTS)
		return -1;
	memcpy(&fd, CMSG_DATA(h), sizeof(int));
	return fd;
}

static int target(int s)
{
	scmp_filter_ctx ctx = seccomp_init(SCMP_ACT_ALLOW);
	int nfd;

	if (!ctx ||
	    seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(mkdir), 0) < 0 ||
	    seccomp_rule_add(ctx, SCMP_ACT_NOTIFY, SCMP_SYS(mkdirat), 0) < 0 ||
	    seccomp_load(ctx) < 0) {
		fprintf(stderr, "target: filter setup failed\n");
		return 1;
	}
	nfd = seccomp_notify_fd(ctx);
	if (nfd < 0 || send_fd(s, nfd) != 0)
		return 1;
	close(nfd);
	seccomp_release(ctx);
	if (mkdir("/tmp/notify-ls-should-not-exist", 0700) == 0) {
		printf("[target] mkdir succeeded: UNEXPECTED\n");
		rmdir("/tmp/notify-ls-should-not-exist");
		return 1;
	}
	printf("[target] mkdir -> %s\n", strerror(errno));
	return errno == EACCES ? 0 : 1;
}

int main(void)
{
	struct seccomp_notif *req;
	struct seccomp_notif_resp *resp;
	int sv[2], nfd, st;
	pid_t pid;

	setvbuf(stdout, NULL, _IONBF, 0);
	if (seccomp_api_get() < 5) {
		fprintf(stderr, "libseccomp API level < 5: no notify support\n");
		return 1;
	}
	if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) != 0)
		return 1;
	pid = fork();
	if (pid == 0) {
		close(sv[0]);
		_exit(target(sv[1]));
	}
	close(sv[1]);
	nfd = recv_fd(sv[0]);
	if (nfd < 0 || seccomp_notify_alloc(&req, &resp) != 0)
		return 1;
	if (seccomp_notify_receive(nfd, req) == 0) {
		printf("[super]  pid %u syscall %d -> deny EACCES\n", req->pid, req->data.nr);
		if (seccomp_notify_id_valid(nfd, req->id) == 0) {
			resp->id = req->id;
			resp->error = -EACCES;
			resp->val = 0;
			resp->flags = 0;
			if (seccomp_notify_respond(nfd, resp) != 0)
				fprintf(stderr, "respond failed\n");
		}
	}
	seccomp_notify_free(req, resp);
	close(nfd);
	waitpid(pid, &st, 0);
	printf("%s\n", WIFEXITED(st) && WEXITSTATUS(st) == 0 ? "RESULT: OK" : "RESULT: FAIL");
	return !(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}
