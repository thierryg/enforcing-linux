// SPDX-License-Identifier: MIT
/*
 * demo.c - one source file, built twice (unhardened and hardened), to show
 * what the toolchain hardening flags change in the ELF image and at run time.
 *
 * Usage:
 *   ./demo-<variant> info            print runtime facts (ASLR, AT_SECURE, ...)
 *   ./demo-<variant> copy <string>   copy <string> into a 16-byte stack buffer
 *                                    (a deliberate, bounded-by-nothing strcpy
 *                                    so that FORTIFY_SOURCE / the stack
 *                                    protector have something to catch)
 *   ./demo-<variant> fmt  <string>   format the user string safely
 *   ./demo-<variant> cfi             indirect call through a mistyped pointer
 *
 * The overflow is intentional and confined to this process. Do not reuse
 * copy_unsafe() as a pattern.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

static int global_data = 42;

/*
 * Deliberately unsafe: no length check. With -D_FORTIFY_SOURCE>=1 and -O1 or
 * higher, glibc turns strcpy() into __strcpy_chk() because the destination
 * size is known at compile time, and aborts on overflow. Without FORTIFY,
 * -fstack-protector-strong places a canary because the function has a local
 * char array.
 */
static __attribute__((noinline)) size_t copy_unsafe(const char *src)
{
	char buf[16];

	strcpy(buf, src); /* NOLINT: intentional, see header comment */
	return strlen(buf);
}

/*
 * Forward-edge CFI demo: call a function through a pointer of the wrong type.
 * This is undefined behavior in C; it is exactly the primitive an attacker
 * gets after corrupting a function pointer. Without CFI the call "works";
 * with clang -fsanitize=cfi-icall the type check fails and the process traps
 * (SIGILL, ud2) before the call.
 */
static long add_one_long(long v)
{
	return v + 1;
}

typedef int (*int_fn)(int);

static int cfi_demo(void)
{
	void *volatile erased = (void *)&add_one_long;
	int_fn fp = (int_fn)erased;

	return fp(41);
}

static void print_info(void)
{
	int stack_var = 0;
	void *heap = malloc(16);

	if (heap == NULL) {
		perror("malloc");
		exit(EXIT_FAILURE);
	}
	/*
	 * With PIE and ASLR (kernel.randomize_va_space=2) all four addresses
	 * change between runs. With -no-pie, &global_data and main are fixed.
	 */
	printf("main        = %p\n", (void *)(uintptr_t)&print_info);
	printf("global_data = %p\n", (void *)&global_data);
	printf("heap        = %p\n", heap);
	printf("stack       = %p\n", (void *)&stack_var);
	/* AT_SECURE is 1 for setuid/setgid/file-capability executions: the
	 * dynamic loader then ignores LD_PRELOAD/LD_LIBRARY_PATH (secure mode). */
	errno = 0;
	unsigned long secure = getauxval(AT_SECURE);

	if (errno != 0)
		perror("getauxval(AT_SECURE)");
	printf("AT_SECURE   = %lu\n", secure);
	printf("LD_PRELOAD  = %s\n", getenv("LD_PRELOAD") ? getenv("LD_PRELOAD") : "(unset)");
	free(heap);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: %s info | cfi | copy <s> | fmt <s>\n", argv[0]);
		return EXIT_FAILURE;
	}
	if (strcmp(argv[1], "info") == 0) {
		print_info();
		return EXIT_SUCCESS;
	}
	if (strcmp(argv[1], "cfi") == 0) {
		printf("indirect call through mistyped pointer returned %d\n", cfi_demo());
		return EXIT_SUCCESS;
	}
	if (argc < 3) {
		fprintf(stderr, "missing argument\n");
		return EXIT_FAILURE;
	}
	if (strcmp(argv[1], "copy") == 0) {
		printf("copied %zu bytes\n", copy_unsafe(argv[2]));
		return EXIT_SUCCESS;
	}
	if (strcmp(argv[1], "fmt") == 0) {
		/* Correct: user data is never the format string. -Wformat-security
		 * would reject printf(argv[2]). */
		printf("%s\n", argv[2]);
		return EXIT_SUCCESS;
	}
	fprintf(stderr, "unknown command: %s\n", argv[1]);
	return EXIT_FAILURE;
}
