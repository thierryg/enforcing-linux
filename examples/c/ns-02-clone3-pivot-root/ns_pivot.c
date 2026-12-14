// SPDX-License-Identifier: MIT
/*
 * ns_pivot.c - a minimal unprivileged "container" built with clone3() and
 * pivot_root(): user + mount + PID + UTS + IPC namespaces.
 *
 * Steps (docs/19-containers/19.6-isolation-tools.md, "chroot vs pivot_root"):
 *   parent: clone3(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWPID|CLONE_NEWUTS|
 *                  CLONE_NEWIPC) -> writes the child's setgroups/uid_map/
 *                  gid_map from the parent user namespace -> signals child.
 *   child : make "/" recursively private; mount a tmpfs as the new root;
 *           bind-mount the host /usr read-only (plus /lib*, /bin symlinks so
 *           the layout looks like a distro); mount a new procfs;
 *           pivot_root(new, new/.oldroot); umount2(".oldroot", MNT_DETACH);
 *           then prove that the host tree is gone and that the read-only
 *           bind mount cannot be written.
 *
 * glibc 2.35 has no clone3() wrapper, so syscall(SYS_clone3, ...) is used.
 * With stack == 0 clone3 behaves like fork(): the child continues on a copy
 * of the parent's stack.
 *
 * Build: make      Run: ./ns_pivot      (no root, no capabilities required)
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>	/* struct clone_args, CLONE_* */
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_clone3
#define SYS_clone3 435	/* same number on x86_64 and arm64 (asm-generic) */
#endif

static void die(const char *what)
{
	fprintf(stderr, "ns_pivot[%d]: %s: %s\n", (int)getpid(), what,
		strerror(errno));
	exit(EXIT_FAILURE);
}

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

static void list_dir(const char *path)
{
	DIR *d = opendir(path);
	struct dirent *de;

	if (!d)
		die(path);
	printf("[child] ls %s:", path);
	while ((de = readdir(d)) != NULL)
		if (de->d_name[0] != '.')
			printf(" %s", de->d_name);
	printf("\n");
	if (closedir(d) < 0)
		die("closedir");
}

static void bind_ro(const char *src, const char *dst)
{
	struct stat st;

	if (lstat(src, &st) < 0)
		return;			/* not present on this host: skip */
	if (S_ISLNK(st.st_mode)) {	/* merged-/usr: /bin -> usr/bin */
		char target[256];
		ssize_t n = readlink(src, target, sizeof(target) - 1);

		if (n < 0)
			die("readlink");
		target[n] = '\0';
		if (symlink(target, dst) < 0)
			die("symlink");
		return;
	}
	if (mkdir(dst, 0755) < 0)
		die(dst);
	if (mount(src, dst, NULL, MS_BIND | MS_REC, NULL) < 0)
		die("bind mount");
	/* Read-only must be applied by a remount of the bind mount. */
	if (mount(NULL, dst, NULL,
		  MS_BIND | MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV,
		  NULL) < 0)
		die("remount ro");
}

static int child_main(int sync_fd, const char *newroot)
{
	char c;
	char path[512];
	struct utsname u;

	/* Wait until the parent has written our uid_map/gid_map. */
	if (read(sync_fd, &c, 1) != 1)
		die("sync read");
	close(sync_fd);

	printf("[child] pid=%d uid=%d (inside new namespaces)\n",
	       (int)getpid(), (int)getuid());

	/* We own this UTS namespace, so this succeeds (contrast with ns-01). */
	if (sethostname("ns-demo", 7) < 0)
		die("sethostname");

	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
		die("make-rprivate /");

	/* The new root must be a mount point: use a size-capped tmpfs. */
	if (mount("tmpfs", newroot, "tmpfs", MS_NOSUID | MS_NODEV,
		  "size=16m,mode=0755") < 0)
		die("mount tmpfs newroot");

	snprintf(path, sizeof(path), "%s/usr", newroot);
	bind_ro("/usr", path);
	snprintf(path, sizeof(path), "%s/bin", newroot);
	bind_ro("/bin", path);
	snprintf(path, sizeof(path), "%s/lib", newroot);
	bind_ro("/lib", path);
	snprintf(path, sizeof(path), "%s/lib64", newroot);
	bind_ro("/lib64", path);
	snprintf(path, sizeof(path), "%s/proc", newroot);
	if (mkdir(path, 0555) < 0)
		die("mkdir proc");
	/*
	 * Mount the new procfs BEFORE pivot_root: an unprivileged procfs mount
	 * is refused (EPERM) unless a fully visible procfs already exists in
	 * this mount namespace (fs/namespace.c: mount_too_revealing()). Once
	 * the old root is detached, the host /proc is gone and the check fails.
	 */
	if (mount("proc", path, "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC,
		  NULL) < 0)
		die("mount proc");
	snprintf(path, sizeof(path), "%s/tmp", newroot);
	if (mkdir(path, 01777) < 0)
		die("mkdir tmp");
	snprintf(path, sizeof(path), "%s/.oldroot", newroot);
	if (mkdir(path, 0700) < 0)
		die("mkdir .oldroot");

	/* pivot_root(2) has no glibc wrapper. */
	if (syscall(SYS_pivot_root, newroot, path) < 0)
		die("pivot_root");
	if (chdir("/") < 0)
		die("chdir /");
	/* Detach the old root: after this the host tree is unreachable. */
	if (umount2("/.oldroot", MNT_DETACH) < 0)
		die("umount2 old root");
	if (rmdir("/.oldroot") < 0)
		die("rmdir .oldroot");

	if (uname(&u) < 0)
		die("uname");
	printf("[child] hostname=%s\n", u.nodename);
	list_dir("/");
	list_dir("/proc/self/ns");
	printf("[child] /home exists? %s\n",
	       access("/home", F_OK) == 0 ? "yes (unexpected)" : "no");

	/* The bind mount is read-only: creating a file must fail (EROFS). */
	if (open("/usr/.ns-demo-write-test", O_CREAT | O_WRONLY | O_CLOEXEC,
		 0600) < 0)
		printf("[child] create in /usr -> %s (expected: RO bind)\n",
		       strerror(errno));

	/*
	 * Mounts propagated from a more privileged mount namespace are locked
	 * together (MNT_LOCKED): /usr was bound with MS_REC, so its sub-mounts
	 * (if any) cannot be revealed by unmounting. Unmounting the top bind
	 * itself is allowed because we created it in our own namespace.
	 */
	if (umount2("/usr", 0) < 0)
		printf("[child] umount /usr -> %s\n", strerror(errno));
	else
		printf("[child] umount /usr -> ok (only affects our mount ns)\n");
	return 0;
}

int main(void)
{
	struct clone_args args;
	char newroot[] = "/tmp/ns-pivot-XXXXXX";
	char path[64], map[64];
	int pipefd[2];
	uid_t uid = geteuid();
	gid_t gid = getegid();
	long pid;
	int status;

	setvbuf(stdout, NULL, _IOLBF, 0);

	if (!mkdtemp(newroot))
		die("mkdtemp");
	if (pipe2(pipefd, O_CLOEXEC) < 0)
		die("pipe2");

	memset(&args, 0, sizeof(args));
	args.flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID |
		     CLONE_NEWUTS | CLONE_NEWIPC;
	args.exit_signal = SIGCHLD;

	pid = syscall(SYS_clone3, &args, sizeof(args));
	if (pid < 0) {
		rmdir(newroot);
		die("clone3");
	}
	if (pid == 0) {
		close(pipefd[1]);
		_exit(child_main(pipefd[0], newroot) == 0 ? 0 : 1);
	}
	close(pipefd[0]);

	printf("[parent] clone3 -> child pid %ld in host PID ns\n", pid);

	/*
	 * The parent sits in the parent user namespace and maps exactly its
	 * own euid/egid (user_namespaces(7), "Defining user and group ID
	 * mappings"). setgroups must be "deny" before writing gid_map.
	 */
	snprintf(path, sizeof(path), "/proc/%ld/setgroups", pid);
	write_file(path, "deny");
	snprintf(path, sizeof(path), "/proc/%ld/uid_map", pid);
	snprintf(map, sizeof(map), "0 %d 1\n", (int)uid);
	write_file(path, map);
	snprintf(path, sizeof(path), "/proc/%ld/gid_map", pid);
	snprintf(map, sizeof(map), "0 %d 1\n", (int)gid);
	write_file(path, map);

	if (write(pipefd[1], "x", 1) != 1)
		die("sync write");
	close(pipefd[1]);

	if (waitpid((pid_t)pid, &status, 0) < 0)
		die("waitpid");
	/* The tmpfs lived only in the child's mount namespace. */
	if (rmdir(newroot) < 0)
		die("rmdir newroot");
	printf("[parent] child exited with %d; removed %s\n",
	       WIFEXITED(status) ? WEXITSTATUS(status) : -1, newroot);
	return WIFEXITED(status) ? WEXITSTATUS(status) : EXIT_FAILURE;
}
