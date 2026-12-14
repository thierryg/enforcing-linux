// SPDX-License-Identifier: GPL-2.0-only
/*
 * kkeyring - a dedicated, restricted kernel keyring plus in-kernel PKCS#7
 * signature verification against it.
 *
 *  - At load time the module creates the keyring ".kkeyring_demo", owned by
 *    GLOBAL_ROOT_UID, not charged to any user quota, and marked KEEP (user
 *    space cannot clear, invalidate or revoke it).
 *  - The keyring carries a custom link restriction: only "asymmetric" keys
 *    (X.509 certificates) may be added, and only until the keyring is sealed
 *    by writing 1 to /sys/module/kkeyring/parameters/seal. Sealing is one-way.
 *  - Writing 1 to .../parameters/verify reads the file named by data_path and
 *    the detached DER PKCS#7 signature named by sig_path (both resolved in the
 *    initial mount namespace, with READING_POLICY so IMA/LoadPin policies
 *    apply) and calls verify_pkcs7_signature() with the dedicated keyring as
 *    the only trust anchor. The write returns 0 on success or the error.
 *
 * Why not restrict_link_by_builtin_trusted()? It exists in
 * include/keys/system_keyring.h but is NOT exported to modules (6.8 and
 * 6.12), so a loadable module cannot use it. In-tree code can.
 *
 * Kernel baselines: built against 6.8 (Ubuntu HWE) and 6.12 LTS.
 * LAB ONLY: never load this on a production host.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <keys/asymmetric-type.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kernel_read_file.h>
#include <linux/key.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/uidgid.h>
#include <linux/verification.h>
#include <linux/vmalloc.h>

#define KKR_MAX_DATA	(16 * 1024 * 1024)	/* refuse larger inputs */
#define KKR_MAX_SIG	(64 * 1024)

static struct key *kkr_keyring;
static bool kkr_sealed;		/* written under kkr_keyring->sem */

static char data_path[256];
module_param_string(data_path, data_path, sizeof(data_path), 0600);
MODULE_PARM_DESC(data_path, "Absolute path of the data to verify (init mount ns)");

static char sig_path[256];
module_param_string(sig_path, sig_path, sizeof(sig_path), 0600);
MODULE_PARM_DESC(sig_path, "Absolute path of the detached DER PKCS#7 signature");

/* ---------------------------------------------------------------------- */
/* Link restriction                                                        */
/* ---------------------------------------------------------------------- */

/*
 * Called by the key core with dest_keyring->sem held for write, for every
 * key_create_or_update()/key_link() into the keyring (add_key(2),
 * KEYCTL_LINK). Returning non-zero refuses the link.
 *
 * Lifetime: this is module text referenced from a keyring. It is safe only
 * because module exit revokes the keyring first: __key_link_begin() fails
 * with -EKEYREVOKED before the restriction is consulted, and key_revoke()
 * takes the same semaphore, so no call can be in progress after it returns.
 */
static int kkr_restrict(struct key *dest_keyring, const struct key_type *type,
			const union key_payload *payload,
			struct key *restriction_key)
{
	if (kkr_sealed)
		return -EPERM;
	if (type != &key_type_asymmetric)
		return -EOPNOTSUPP;
	return 0;
}

/* ---------------------------------------------------------------------- */
/* Parameters with side effects                                            */
/* ---------------------------------------------------------------------- */

static int seal_set(const char *val, const struct kernel_param *kp)
{
	bool v;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret)
		return ret;
	if (!v)
		return kkr_sealed ? -EPERM : 0;	/* one-way switch */

	/* Exclude in-flight links: they run with the keyring sem held. */
	down_write(&kkr_keyring->sem);
	kkr_sealed = true;
	up_write(&kkr_keyring->sem);
	pr_info("keyring %d sealed\n", key_serial(kkr_keyring));
	return 0;
}

static int seal_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%d\n", READ_ONCE(kkr_sealed));
}

static const struct kernel_param_ops seal_ops = {
	.set = seal_set,
	.get = seal_get,
};
module_param_cb(seal, &seal_ops, NULL, 0600);
MODULE_PARM_DESC(seal, "Write 1 to refuse any further key additions (one-way)");

static int keyring_id_get(char *buf, const struct kernel_param *kp)
{
	return sysfs_emit(buf, "%d\n", kkr_keyring ? key_serial(kkr_keyring) : 0);
}

static const struct kernel_param_ops keyring_id_ops = {
	.get = keyring_id_get,
};
module_param_cb(keyring_id, &keyring_id_ops, NULL, 0444);
MODULE_PARM_DESC(keyring_id, "Serial number of the dedicated keyring (read-only)");

/*
 * The module's param lock is held by sysfs around every ->set(), so
 * data_path and sig_path cannot change while this runs.
 */
static int verify_set(const char *val, const struct kernel_param *kp)
{
	void *data = NULL, *sig = NULL;
	ssize_t data_len, sig_len;
	bool v;
	int ret;

	ret = kstrtobool(val, &v);
	if (ret || !v)
		return ret;
	if (data_path[0] != '/' || sig_path[0] != '/')
		return -EINVAL;

	data_len = kernel_read_file_from_path_initns(data_path, 0, &data,
						     KKR_MAX_DATA, NULL,
						     READING_POLICY);
	if (data_len < 0)
		return data_len;

	sig_len = kernel_read_file_from_path_initns(sig_path, 0, &sig,
						    KKR_MAX_SIG, NULL,
						    READING_POLICY);
	if (sig_len < 0) {
		ret = sig_len;
		goto out;
	}

	/*
	 * trusted_keys = our keyring: only certificates in .kkeyring_demo can
	 * vouch for the signature. NULL would mean the builtin keyring and
	 * VERIFY_USE_SECONDARY_KEYRING the builtin + secondary keyrings.
	 */
	ret = verify_pkcs7_signature(data, data_len, sig, sig_len, kkr_keyring,
				     VERIFYING_UNSPECIFIED_SIGNATURE,
				     NULL, NULL);
	pr_info("verify %s with %s: %s (%d)\n", data_path, sig_path,
		ret ? "REJECTED" : "OK", ret);
out:
	vfree(sig);
	vfree(data);
	return ret;
}

static const struct kernel_param_ops verify_ops = {
	.set = verify_set,
};
module_param_cb(verify, &verify_ops, NULL, 0200);
MODULE_PARM_DESC(verify, "Write 1 to verify data_path against sig_path");

/* ---------------------------------------------------------------------- */
/* Module lifecycle                                                        */
/* ---------------------------------------------------------------------- */

static int __init kkr_init(void)
{
	struct key_restriction *restriction;

	/* Ownership passes to the keyring; keyring_destroy() kfree()s it. */
	restriction = kzalloc(sizeof(*restriction), GFP_KERNEL);
	if (!restriction)
		return -ENOMEM;
	restriction->check = kkr_restrict;

	/*
	 * Possessor (this module holds the only possessing reference): all but
	 * SETATTR. Owner root (not possessor): view/read/search/write, so that
	 * root can add certificates with keyctl before sealing. No LINK and no
	 * SETATTR for user space: it cannot link the keyring elsewhere or
	 * change its permissions.
	 */
	kkr_keyring = keyring_alloc(".kkeyring_demo",
				    GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
				    current_cred(),
				    (KEY_POS_ALL & ~KEY_POS_SETATTR) |
				    KEY_USR_VIEW | KEY_USR_READ |
				    KEY_USR_WRITE | KEY_USR_SEARCH,
				    KEY_ALLOC_NOT_IN_QUOTA | KEY_ALLOC_SET_KEEP,
				    restriction, NULL);
	if (IS_ERR(kkr_keyring)) {
		int ret = PTR_ERR(kkr_keyring);

		/*
		 * Same pattern as security/integrity/digsig.c. Caveat: if the
		 * failure came from key_instantiate_and_link() (not key_alloc()),
		 * the keyring already owned the restriction; with dest == NULL
		 * that step has no failure path in practice. See 31.3.
		 */
		kfree(restriction);
		kkr_keyring = NULL;
		return ret;
	}

	pr_info("keyring .kkeyring_demo created, serial %d\n",
		key_serial(kkr_keyring));
	return 0;
}

static void __exit kkr_exit(void)
{
	/*
	 * Revoke first so kkr_restrict() can never be called again, then drop
	 * our reference; the key garbage collector destroys the keyring (and
	 * frees the restriction) once user-space references are gone.
	 */
	key_revoke(kkr_keyring);
	key_put(kkr_keyring);
	pr_info("keyring revoked\n");
}

module_init(kkr_init);
module_exit(kkr_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Dedicated restricted keyring and PKCS#7 verification (teaching example)");
MODULE_AUTHOR("Linux Kernel Security & System Hardening authors");
