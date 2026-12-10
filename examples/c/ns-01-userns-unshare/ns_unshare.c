// SPDX-License-Identifier: MIT
/*
 * ns_unshare.c - unprivileged user + mount + PID namespace demo.
 *
 * Demonstrates (SPEC §9, docs/19-containers/19.1-namespaces.md):
 *   1. unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID) as an ordinary user;
 *   2. writing /proc/self/setgroups ("deny") then uid_map/gid_map, mapping the
 *      caller's UID/GID to 0 inside the namespace (no newuidmap helper needed
 *      for a single self-mapping);
 *   3. fork() so the child becomes PID 1 of the new PID namespace;
 *   4. mounting a fresh procfs that only shows the new PID namespace;
 *   5. that "root" inside a user namespace holds a full capability set that is
 *      only effective over resources owned by that namespace: sethostname()
 *      still fails with EPERM because the UTS namespace is owned by the
 *      initial user namespace.
 *
 * Build: make      Run: ./ns_unshare      (no root, no capabilities required)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *what)
{
	fprintf(stderr, "ns_unshare: %s: %s\n", what, strerror(errno));
	exit(EXIT_FAILURE);
}

/* Write a whole string to a /proc file; the kernel requires one write(). */
static void write_file(const char *path, const char *buf)
{
	int fd = open(path, O_WRONLY | O_CLOEXEC);
	ssize_t len = (ssize_t)strlen(buf);

	if (fd < 0)
		die(path);
	if (write(fd, buf, (size_t)len) != len)
		die(path);
	if (close(fd) < 0)
		die(path);
}

/* Print the lines of /proc/self/status that matter for the demo. */
static void show_status(const char *tag)
{
	char line[256];
	FILE *f = fopen("/proc/self/status", "re");

	if (!f)
		die("/proc/self/status");
	while (fgets(line, sizeof(line), f)) {
		if (!strncmp(line, "Uid:", 4) || !strncmp(line, "CapEff:", 7) ||
		    !strncmp(line, "NSpid:", 6))
			printf("[%s] %s", tag, line);
	}
	if (fclose(f) != 0)
		die("fclose");
}

static int count_proc_pids(void)
{
	/* Count numeric directories (PIDs) in the freshly mounted /proc. */
	DIR *d = opendir("/proc");
	struct dirent *de;
	int n = 0;

	if (!d)
		die("opendir /proc");
	while ((de = readdir(d)) != NULL) {
		const char *c = de->d_name;

		while (*c >= '0' && *c <= '9')
			c++;
		if (*c == '\0' && c != de->d_name)
			n++;
	}
	if (closedir(d) < 0)
		die("closedir");
	return n;
}

static int child_main(void)
{
	printf("[child] getpid()=%d getppid()=%d (PID 1 of the new PID ns)\n",
	       (int)getpid(), (int)getppid());
	show_status("child");

	/* Stop mount events propagating back to the host mount namespace. */
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
		die("mount --make-rprivate /");

	/*
	 * A procfs instance reflects the PID namespace of the mounter. The
	 * kernel allows it here because this user namespace owns both the
	 * mount and the PID namespace (fs/proc/root.c, FS_USERNS_MOUNT) and a
	 * fully visible proc exists already (fs/namespace.c: mount_too_revealing()).
	 */
	if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC,
		  NULL) < 0)
		die("mount proc");
	printf("[child] processes visible in new /proc: %d\n",
	       count_proc_pids());

	/* Capabilities are scoped: the UTS ns belongs to the initial userns. */
	if (sethostname("evil", 4) < 0)
		printf("[child] sethostname() -> %s (expected: UTS ns not owned by us)\n",
		       strerror(errno));
	else
		printf("[child] sethostname() unexpectedly succeeded\n");

	/* Root in the userns cannot read files the real UID cannot read. */
	if (access("/etc/shadow", R_OK) < 0)
		printf("[child] access(/etc/shadow, R_OK) -> %s (expected)\n",
		       strerror(errno));
	return 0;
}

int main(void)
{
	char map[64];
	uid_t uid = geteuid();
	gid_t gid = getegid();
	pid_t pid;
	int status;

	/* Line-buffer stdout so output survives fork() and _exit() when piped. */
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("[parent] uid=%d gid=%d pid=%d\n", (int)uid, (int)gid,
	       (int)getpid());
	show_status("parent");

	if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID) < 0)
		die("unshare (check kernel.unprivileged_userns_clone, "
		    "user.max_user_namespaces, AppArmor userns restriction)");

	/* setgroups must be denied before an unprivileged gid_map write. */
	write_file("/proc/self/setgroups", "deny");
	snprintf(map, sizeof(map), "0 %d 1\n", (int)uid);
	write_file("/proc/self/uid_map", map);
	snprintf(map, sizeof(map), "0 %d 1\n", (int)gid);
	write_file("/proc/self/gid_map", map);

	printf("[parent] after unshare: uid=%d (mapped), still pid=%d "
	       "(CLONE_NEWPID applies to children only)\n",
	       (int)geteuid(), (int)getpid());

	pid = fork();
	if (pid < 0)
		die("fork");
	if (pid == 0)
		_exit(child_main() == 0 ? EXIT_SUCCESS : EXIT_FAILURE);

	if (waitpid(pid, &status, 0) < 0)
		die("waitpid");
	printf("[parent] child (host-visible pid %d) exited with %d\n",
	       (int)pid, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
}
