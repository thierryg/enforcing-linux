// SPDX-License-Identifier: MIT
/*
 * ambient.c - ambient capabilities (Linux 4.3+) without libcap.
 *
 * The ambient set is the only way to pass a capability across execve(2) to
 * an *unprivileged* program (no file capabilities, not set-user-ID) without
 * making the process root. The rules (capabilities(7)):
 *
 *   P'(ambient)   = (file is privileged) ? 0 : P(ambient)
 *   P'(permitted) = (P(inheritable) & F(inheritable)) |
 *                   (F(permitted) & P(bounding)) | P'(ambient)
 *   P'(effective) = F(effective) ? P'(permitted) : P'(ambient)
 *
 * and a capability can be in the ambient set only while it is in BOTH the
 * permitted and the inheritable set (security/commoncap.c: cap_task_prctl(),
 * and cap_capset()/cap_emulate_setxuid() trim the ambient set otherwise).
 *
 * To make the demonstration meaningful inside a user namespace, where our
 * uid is 0, we first set SECBIT_NOROOT so that uid 0 gets no special
 * treatment at execve(2). The child then behaves exactly like a non-root
 * service would. We also create a network namespace owned by the new user
 * namespace, so CAP_NET_BIND_SERVICE in that namespace really allows
 * binding to port 80 (net/ipv4/af_inet.c: __inet_bind ->
 * inet_port_requires_bind_service -> ns_capable(net->user_ns, ...)).
 */
#include "caps_common.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/wait.h>

static void try_bind80(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET,
				 .sin_port = htons(80),
				 .sin_addr.s_addr = htonl(INADDR_ANY) };
	int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);

	if (fd < 0) {
		perror("socket");
		return;
	}
	if (bind(fd, (struct sockaddr *)&a, sizeof(a)) == 0)
		printf("  bind(0.0.0.0:80): OK\n");
	else
		printf("  bind(0.0.0.0:80): %s\n", strerror(errno));
	close(fd);
}

static void try_chroot(void)
{
	if (chroot("/") == 0)
		printf("  chroot(\"/\"): OK\n");
	else
		printf("  chroot(\"/\"): %s\n", strerror(errno));
}

/* Child side: what an exec'd, capability-unaware program sees. */
static int child_mode(const char *label)
{
	caps_report(label);
	try_bind80();
	try_chroot();
	return 0;
}

static int run_child(char *self, const char *label)
{
	pid_t pid;
	int st;

	fflush(stdout);
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return -1;
	}
	if (pid == 0) {
		char *const args[] = { self, "--child", (char *)label, NULL };
		char *const envp[] = { NULL };

		execve("/proc/self/exe", args, envp);
		perror("execve");
		_exit(127);
	}
	if (waitpid(pid, &st, 0) < 0) {
		perror("waitpid");
		return -1;
	}
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int main(int argc, char **argv)
{
	const int c = CAP_NET_BIND_SERVICE;
	struct capsets s;

	if (argc > 2 && strcmp(argv[1], "--child") == 0)
		return child_mode(argv[2]);

	if (enter_userns(CLONE_NEWNET) != 0)
		return EXIT_FAILURE;

	if (prctl(PR_SET_SECUREBITS,
		  (unsigned long)(SECBIT_NOROOT | SECBIT_NOROOT_LOCKED), 0, 0,
		  0) != 0) {
		perror("PR_SET_SECUREBITS");
		return EXIT_FAILURE;
	}
	caps_report("parent (userns root, SECBIT_NOROOT)");

	/* Scenario 1: nothing in the ambient set. */
	run_child(argv[0], "child 1: no ambient");

	/* Scenario 2: raising without the inheritable bit fails. */
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (unsigned long)c, 0,
		  0) != 0)
		printf("raise %s without inheritable: %s (expected)\n",
		       cap_name(c), strerror(errno));

	/* Put the capability in the inheritable set, then raise it. */
	if (caps_get(&s) != 0) {
		perror("capget");
		return EXIT_FAILURE;
	}
	s.inh |= cap_bit(c);
	if (caps_set(&s) != 0) {
		perror("capset(inheritable)");
		return EXIT_FAILURE;
	}
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (unsigned long)c, 0,
		  0) != 0) {
		perror("PR_CAP_AMBIENT_RAISE");
		return EXIT_FAILURE;
	}
	printf("raised %s into the ambient set (IS_SET=%d)\n", cap_name(c),
	       prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, (unsigned long)c,
		     0, 0));
	run_child(argv[0], "child 2: ambient={net_bind_service}");

	/* Scenario 3: dropping the inheritable bit silently clears ambient. */
	s.inh &= ~cap_bit(c);
	if (caps_set(&s) != 0) {
		perror("capset(drop inheritable)");
		return EXIT_FAILURE;
	}
	printf("after removing %s from inheritable: ambient IS_SET=%d\n",
	       cap_name(c),
	       prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, (unsigned long)c,
		     0, 0));

	/* Scenario 4: CLEAR_ALL. */
	s.inh |= cap_bit(c);
	if (caps_set(&s) != 0 ||
	    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (unsigned long)c, 0,
		  0) != 0) {
		perror("re-raise");
		return EXIT_FAILURE;
	}
	if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0) {
		perror("PR_CAP_AMBIENT_CLEAR_ALL");
		return EXIT_FAILURE;
	}
	run_child(argv[0], "child 3: after CLEAR_ALL");
	return EXIT_SUCCESS;
}
