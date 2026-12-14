// SPDX-License-Identifier: GPL-2.0
/*
 * lab06-fetch - small program used to write an AppArmor profile (lab 06).
 *
 * It performs a fixed list of actions and prints OK or DENIED for each:
 *   conf     read /etc/lab06/lab06.conf
 *   connect  TCP connect to target=HOST:PORT from the config (IPv4)
 *   udp      create an AF_INET datagram socket      (profile: audit deny)
 *   probe    open every probe=PATH from the config  (profile: audit deny)
 *   exec     run /bin/sh -c true                    (profile: no x rule)
 *   report   write /var/lib/lab06/report.txt
 *
 * Build: cc -O2 -Wall -Wextra -D_FORTIFY_SOURCE=2 -fPIE -pie -o lab06-fetch lab06-fetch.c
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#define CONF    "/etc/lab06/lab06.conf"
#define REPORT  "/var/lib/lab06/report.txt"
#define MAXPROBE 8

static FILE *rep;

static void result(const char *what, const char *obj, int err)
{
	char line[512];

	snprintf(line, sizeof(line), "%-8s %-36s %s%s%s\n", what, obj,
		 err ? "DENIED (" : "OK", err ? strerror(err) : "", err ? ")" : "");
	fputs(line, stdout);
	if (rep)
		fputs(line, rep);
}

static void do_connect(const char *target)
{
	char host[64] = "127.0.0.1";
	int port = 22, s, err = 0;
	struct sockaddr_in sa = { .sin_family = AF_INET };

	if (sscanf(target, "%63[^:]:%d", host, &port) < 1 ||
	    inet_pton(AF_INET, host, &sa.sin_addr) != 1) {
		result("connect", target, EINVAL);
		return;
	}
	sa.sin_port = htons((unsigned short)port);
	s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0 || connect(s, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		err = errno;
	if (s >= 0)
		close(s);
	result("connect", target, err);
}

static void do_udp(void)
{
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	result("udp", "socket(AF_INET, SOCK_DGRAM)", s < 0 ? errno : 0);
	if (s >= 0)
		close(s);
}

static void do_probe(const char *path)
{
	FILE *f = fopen(path, "r");

	result("probe", path, f ? 0 : errno);
	if (f)
		fclose(f);
}

static void do_exec(void)
{
	int status = 0;
	pid_t pid = fork();

	if (pid == 0) {
		execl("/bin/sh", "sh", "-c", "true", (char *)NULL);
		_exit(errno == EACCES ? 126 : 127);
	}
	if (pid < 0 || waitpid(pid, &status, 0) < 0) {
		result("exec", "/bin/sh -c true", errno);
		return;
	}
	result("exec", "/bin/sh -c true",
	       WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : EACCES);
}

int main(void)
{
	char line[256], target[256] = "127.0.0.1:22";
	char probes[MAXPROBE][256];
	int nprobe = 0, i;
	FILE *conf = fopen(CONF, "r");

	if (!conf) {
		result("conf", CONF, errno);
		return 1;
	}
	while (fgets(line, sizeof(line), conf)) {
		line[strcspn(line, "\r\n")] = '\0';
		if (strncmp(line, "target=", 7) == 0)
			snprintf(target, sizeof(target), "%s", line + 7);
		else if (strncmp(line, "probe=", 6) == 0 && nprobe < MAXPROBE)
			snprintf(probes[nprobe++], sizeof(probes[0]), "%s", line + 6);
	}
	fclose(conf);
	result("conf", CONF, 0);

	rep = fopen(REPORT, "w");
	do_connect(target);
	do_udp();
	for (i = 0; i < nprobe; i++)
		do_probe(probes[i]);
	do_exec();
	if (rep) {
		fclose(rep);
		rep = NULL;
		result("report", REPORT, 0);
	} else {
		result("report", REPORT, errno);
	}
	return 0;
}
