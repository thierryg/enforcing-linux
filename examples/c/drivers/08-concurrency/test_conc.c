// SPDX-License-Identifier: GPL-2.0
/*
 * test_conc - stress and lifetime test for /dev/lks_conc (lab example 08).
 *   test_conc            concurrent readers/writers, torn-read check
 *   test_conc --unplug   additionally (root) disconnect/reconnect
 */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "lks_conc.h"

#define ITERS 20000

static const char *const msgs[] = {
	"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
};

static int g_fd;
static atomic_int g_torn;

static void *writer(void *arg)
{
	const char *m = msgs[(long)arg & 1];
	int i;

	for (i = 0; i < ITERS; i++)
		if (write(g_fd, m, strlen(m)) < 0)
			break;
	return NULL;
}

static void *reader(void *arg)
{
	char buf[LKS_CONC_MSG_MAX + 1];
	ssize_t n;
	int i;

	(void)arg;
	for (i = 0; i < ITERS; i++) {
		n = read(g_fd, buf, sizeof(buf) - 1);
		if (n < 0)
			break;
		buf[n] = '\0';
		/* Initial "generation N\n" or one complete message, never mixed. */
		if (strncmp(buf, "generation", 10) && strcmp(buf, msgs[0]) &&
		    strcmp(buf, msgs[1]))
			atomic_store(&g_torn, 1);
	}
	return NULL;
}

static int stats(int fd, const char *label)
{
	struct lks_conc_stats st;

	memset(&st, 0, sizeof(st));
	if (ioctl(fd, LKS_CONC_STATS, &st) < 0) {
		fprintf(stderr, "STATS: %s\n", strerror(errno));
		return -1;
	}
	printf("%s: gen=%u refs=%u dead=%u reads=%llu writes=%llu\n", label,
	       st.generation, st.refs, st.dead, (unsigned long long)st.reads,
	       (unsigned long long)st.writes);
	return 0;
}

int main(int argc, char **argv)
{
	int unplug = argc > 1 && !strcmp(argv[1], "--unplug");
	const char *path = "/dev/lks_conc";
	pthread_t th[4];
	char buf[64];
	long i;
	int fd2, torn;

	g_fd = open(path, O_RDWR | O_CLOEXEC);
	if (g_fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return EXIT_FAILURE;
	}
	for (i = 0; i < 4; i++)
		if (pthread_create(&th[i], NULL, i < 2 ? writer : reader,
				   (void *)i)) {
			fprintf(stderr, "pthread_create failed\n");
			return EXIT_FAILURE;
		}
	for (i = 0; i < 4; i++)
		pthread_join(th[i], NULL);
	torn = atomic_load(&g_torn);
	printf("[%s] no torn reads under concurrent writers\n",
	       torn ? "FAIL" : "ok");
	if (stats(g_fd, "after stress") < 0)
		return EXIT_FAILURE;

	if (unplug) {
		if (ioctl(g_fd, LKS_CONC_DISCONNECT) < 0) {
			fprintf(stderr, "DISCONNECT: %s\n", strerror(errno));
			return EXIT_FAILURE;
		}
		printf("read on old fd after disconnect: %s\n",
		       read(g_fd, buf, sizeof(buf)) < 0 ? strerror(errno) :
		       "succeeded (unexpected)");
		fd2 = open(path, O_RDWR | O_CLOEXEC);
		printf("new open after disconnect: %s\n",
		       fd2 < 0 ? strerror(errno) : "succeeded (unexpected)");
		if (fd2 >= 0)
			close(fd2);
		stats(g_fd, "old fd (object kept alive by this fd)");
		if (ioctl(g_fd, LKS_CONC_RECONNECT) < 0) {
			fprintf(stderr, "RECONNECT: %s\n", strerror(errno));
			return EXIT_FAILURE;
		}
		fd2 = open(path, O_RDWR | O_CLOEXEC);
		if (fd2 < 0) {
			fprintf(stderr, "open after reconnect: %s\n",
				strerror(errno));
			return EXIT_FAILURE;
		}
		stats(fd2, "new fd");
		close(fd2);
	}
	close(g_fd);
	puts(torn ? "FAIL" : "PASS");
	return torn ? EXIT_FAILURE : EXIT_SUCCESS;
}
