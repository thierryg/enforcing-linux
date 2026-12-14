// SPDX-License-Identifier: MIT
/*
 * echod.c - a deliberately small reference daemon used to TEST the
 * "custom daemon" seccomp profiles (OCI JSON and systemd SystemCallFilter=).
 *
 *   echod [port]     listen on 0.0.0.0:<port> (default 8099), epoll loop,
 *                    echo each line back, exit cleanly on SIGTERM/SIGINT.
 *
 * Syscall footprint after start-up (what the profile has to allow):
 *   socket bind listen setsockopt accept4 epoll_create1 epoll_ctl epoll_wait
 *   read write close rt_sigaction rt_sigprocmask rt_sigreturn signalfd4
 *   exit_group (+ the dynamic loader / libc start-up set).
 * It never forks, execs, opens files after start-up, or changes credentials.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAXEV 32

int main(int argc, char **argv)
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY) };
	struct epoll_event ev, evs[MAXEV];
	sigset_t mask;
	int lfd, efd, sfd, one = 1, served = 0;
	long port = argc > 1 ? strtol(argv[1], NULL, 10) : 8099;

	if (port <= 0 || port > 65535) {
		fprintf(stderr, "echod: bad port\n");
		return 2;
	}
	sa.sin_port = htons((uint16_t)port);
	sigemptyset(&mask);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGINT);
	if (sigprocmask(SIG_BLOCK, &mask, NULL) != 0 ||
	    (sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK)) < 0) {
		perror("echod: signalfd");
		return 1;
	}
	lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
	if (lfd < 0 || setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(lfd, 16) != 0) {
		perror("echod: listen");
		return 1;
	}
	efd = epoll_create1(EPOLL_CLOEXEC);
	if (efd < 0) {
		perror("echod: epoll_create1");
		return 1;
	}
	ev.events = EPOLLIN;
	ev.data.fd = lfd;
	if (epoll_ctl(efd, EPOLL_CTL_ADD, lfd, &ev) != 0)
		return 1;
	ev.data.fd = sfd;
	if (epoll_ctl(efd, EPOLL_CTL_ADD, sfd, &ev) != 0)
		return 1;
	fprintf(stderr, "echod: listening on port %ld\n", port);

	for (;;) {
		int n = epoll_wait(efd, evs, MAXEV, -1);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			perror("echod: epoll_wait");
			return 1;
		}
		for (int i = 0; i < n; i++) {
			int fd = evs[i].data.fd;

			if (fd == sfd) {
				fprintf(stderr, "echod: signal, served %d connection(s), exiting\n",
					served);
				return 0;
			}
			if (fd == lfd) {
				int c = accept4(lfd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);

				if (c < 0)
					continue;
				ev.events = EPOLLIN | EPOLLRDHUP;
				ev.data.fd = c;
				if (epoll_ctl(efd, EPOLL_CTL_ADD, c, &ev) != 0)
					close(c);
				served++;
				continue;
			}
			{
				char buf[4096];
				ssize_t r = read(fd, buf, sizeof(buf));

				if (r <= 0) {
					close(fd);   /* close removes it from the epoll set */
					continue;
				}
				if (write(fd, buf, (size_t)r) != r)
					close(fd);
			}
		}
	}
}
