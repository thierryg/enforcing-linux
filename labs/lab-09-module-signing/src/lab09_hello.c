// SPDX-License-Identifier: GPL-2.0
/*
 * Trivial out-of-tree module used to practise module signing (lab 09).
 * It does nothing but log on load and unload, so a load failure can only
 * come from the signature policy, never from the module's own code.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/init.h>
#include <linux/module.h>

static int __init lab09_init(void)
{
	pr_info("loaded (signature accepted or not enforced)\n");
	return 0;
}

static void __exit lab09_exit(void)
{
	pr_info("unloaded\n");
}

module_init(lab09_init);
module_exit(lab09_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Linux Kernel Security & System Hardening - lab 09");
MODULE_DESCRIPTION("Trivial module for the module-signing lab");
