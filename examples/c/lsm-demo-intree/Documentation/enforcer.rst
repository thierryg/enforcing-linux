.. SPDX-License-Identifier: GPL-2.0

========
Enforcer
========

Enforcer is a small example LSM that implements a deny-list policy. It
exists to document how an in-tree LSM is put together; it is not meant to
replace SELinux, AppArmor, Landlock or a BPF LSM policy.

Enabling
========

Build with ``CONFIG_SECURITY_ENFORCER=y`` and make sure ``enforcer`` is
listed in ``CONFIG_LSM`` or in the ``lsm=`` boot parameter. The active
list is visible in ``/sys/kernel/security/lsm``. The ``enforcer=`` boot
parameter accepts ``off``, ``permissive`` and ``enforcing``.

Policy
======

The policy is written, in a single ``write()``, to
``/sys/kernel/security/enforcer/policy``. Each line is one rule::

  deny_exec    <absolute path>
  deny_open    <absolute path>
  confine      <absolute path>
  deny_connect <IPv4|IPv6>[/<prefix>] [<port>]
  deny_modreq  confined|all

``deny_exec`` applies to every task. Executing a file named by a
``confine`` rule marks the new credentials as confined; the mark is
inherited and cannot be removed. Confined tasks are subject to
``deny_open``, ``deny_connect`` and ``deny_modreq confined``, and may not
signal or ptrace unconfined tasks or change the policy.

Paths are resolved when the policy is written, in the writer's mount
namespace, and rules match the inode. The referenced paths stay pinned
until the policy is replaced, so their file systems cannot be unmounted.

Modes
=====

``/sys/kernel/security/enforcer/mode`` reads ``permissive`` or
``enforcing``, followed by ``locked`` once locked. Writing ``lock``
selects enforcing mode and makes both the mode and the policy immutable
until reboot. All writes need ``CAP_MAC_ADMIN`` in the initial user
namespace, both when the file is opened and when it is written.

Auditing
========

Denials produce ``AVC`` audit records with ``lsm=enforcer``, rate limited
globally and per task. ``/sys/kernel/security/enforcer/stats`` reports
per-operation counters.
