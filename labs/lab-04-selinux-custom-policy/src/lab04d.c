// SPDX-License-Identifier: GPL-2.0
/*
 * lab04d - tiny TCP daemon used to exercise a custom SELinux policy module.
 *
 *   reads    /etc/lab04d/lab04d.conf        (lab04d_conf_t)
 *   writes   /var/lib/lab04d/heartbeat      (lab04d_var_lib_t)
 *   appends  /var/log/lab04d/lab04d.log     (lab04d_log_t)
 *   listens  127.0.0.1:9404                 (lab04d_port_t)
 *
 * If the configuration contains "probe_shadow=1" it also tries to read
 * /etc/shadow: a stand-in for a bug or a compromise. The policy must keep
 * denying that, whatever audit2allow suggests.
 *
 * Build: cc -O2 -Wall -Wextra -D_FORTIFY_SOURCE=2 -fPIE -pie -o lab04d lab04d.c
 */
#define _GNU_SOURCE	/* accept4() */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CONF   "/etc/lab04d/lab04d.conf"
#define BEAT   "/var/lib/lab04d/heartbeat"
#define LOGF   "/var/log/lab04d/lab04d.log"
#define PORT   9404

static volatile sig_atomic_t stop;

static void on_term(int sig) { (void)sig; stop = 1; }

static void logmsg(const char *what, int err)
{
	FILE *f = fopen(LOGF, "a");

	/* stderr goes to the journal; the log file is the SELinux test */
	fprintf(stderr, "lab04d: %s%s%s\n", what, err ? ": " : "",
		err ? strerror(err) : "");
	if (!f)
		return;
	fprintf(f, "%ld %s%s%s\n", (long)time(NULL), what, err ? ": " : "",
		err ? strerror(err) : "");
	fclose(f);
}

static int conf_flag(const char *key)
{
	char line[256];
	int on = 0;
	FILE *f = fopen(CONF, "r");

	if (!f) {
		logmsg("cannot read " CONF, errno);
		return 0;
	}
	while (fgets(line, sizeof(line), f))
		if (strncmp(line, key, strlen(key)) == 0 &&
		    line[strlen(key)] == '=' && line[strlen(key) + 1] == '1')
			on = 1;
	fclose(f);
	return on;
}

static void heartbeat(void)
{
	FILE *f = fopen(BEAT, "w");

	if (!f) {
		logmsg("cannot write " BEAT, errno);
		return;
	}
	fprintf(f, "%ld\n", (long)time(NULL));
	fclose(f);
}

int main(void)
{
	struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	struct sigaction act = { .sa_handler = on_term };
	int one = 1, s;

	sigaction(SIGTERM, &act, NULL);
	sigaction(SIGINT, &act, NULL);
	logmsg("starting", 0);

	if (conf_flag("probe_shadow")) {
		FILE *f = fopen("/etc/shadow", "r");

		logmsg(f ? "probe_shadow: /etc/shadow OPENED (policy too wide!)"
			 : "probe_shadow: /etc/shadow refused", f ? 0 : errno);
		if (f)
			fclose(f);
	}

	s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (s < 0) {
		logmsg("socket", errno);
		return 1;
	}
	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(s, 8) < 0) {
		logmsg("bind/listen 127.0.0.1:9404", errno);
		return 1;
	}
	logmsg("listening on 127.0.0.1:9404", 0);

	while (!stop) {
		int c = accept4(s, NULL, NULL, SOCK_CLOEXEC);

		if (c < 0) {
			if (errno == EINTR)
				continue;
			logmsg("accept", errno);
			break;
		}
		heartbeat();
		if (write(c, "ok\n", 3) != 3)
			logmsg("write", errno);
		close(c);
	}
	close(s);
	logmsg("stopping", 0);
	return 0;
}
