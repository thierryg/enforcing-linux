#!/usr/bin/env python3
"""check-restricted.py - offline lint of Kubernetes manifests against the main
controls of the Pod Security Standard "restricted" (plus a few extra checks).

This is NOT a replacement for Pod Security Admission or a policy engine
(Kyverno, Gatekeeper); it is a quick pre-commit check that runs without a
cluster. Usage: ./check-restricted.py *.yaml   (exit 1 if any violation)
Requires PyYAML (Debian/Ubuntu: python3-yaml; RHEL/Fedora: python3-pyyaml;
SUSE: python3-PyYAML; Arch: python-yaml; Alpine: py3-yaml).
"""
from __future__ import annotations

import sys
from typing import Any, Iterator

import yaml

ALLOWED_VOLUMES = {"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
                   "persistentVolumeClaim", "projected", "secret"}


def pod_specs(doc: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    kind = doc.get("kind", "")
    name = f"{kind}/{doc.get('metadata', {}).get('name', '?')}"
    spec = doc.get("spec", {}) or {}
    if kind == "Pod":
        yield name, spec
    elif kind in {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}:
        yield name, spec.get("template", {}).get("spec", {})
    elif kind == "CronJob":
        yield name, (spec.get("jobTemplate", {}).get("spec", {})
                     .get("template", {}).get("spec", {}))


def check(name: str, spec: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    psc = spec.get("securityContext", {}) or {}
    for f in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(f):
            errs.append(f"{name}: {f}=true")
    for vol in spec.get("volumes", []) or []:
        kinds = set(vol) - {"name"}
        if not kinds <= ALLOWED_VOLUMES:
            errs.append(f"{name}: volume {vol.get('name')} uses {kinds - ALLOWED_VOLUMES}")
    if spec.get("hostUsers", True):
        errs.append(f"{name}: hostUsers not false (extra check, not PSS)")
    containers = (spec.get("containers", []) or []) + (spec.get("initContainers", []) or [])
    for c in containers:
        csc = c.get("securityContext", {}) or {}
        cn = f"{name}/{c.get('name')}"
        if csc.get("privileged"):
            errs.append(f"{cn}: privileged")
        if csc.get("allowPrivilegeEscalation", True) is not False:
            errs.append(f"{cn}: allowPrivilegeEscalation must be false")
        if not (csc.get("runAsNonRoot") or psc.get("runAsNonRoot")):
            errs.append(f"{cn}: runAsNonRoot not set")
        if 0 in (csc.get("runAsUser"), psc.get("runAsUser")):
            errs.append(f"{cn}: runAsUser 0")
        caps = csc.get("capabilities", {}) or {}
        if "ALL" not in (caps.get("drop") or []):
            errs.append(f"{cn}: capabilities.drop must contain ALL")
        if set(caps.get("add") or []) - {"NET_BIND_SERVICE"}:
            errs.append(f"{cn}: capabilities.add beyond NET_BIND_SERVICE")
        sp = (csc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type")
        if sp not in ("RuntimeDefault", "Localhost"):
            errs.append(f"{cn}: seccompProfile must be RuntimeDefault or Localhost")
        if not csc.get("readOnlyRootFilesystem"):
            errs.append(f"{cn}: readOnlyRootFilesystem not true (extra check, not PSS)")
        if not (c.get("resources", {}) or {}).get("limits"):
            errs.append(f"{cn}: no resource limits (extra check, not PSS)")
    return errs


def main(paths: list[str]) -> int:
    errors: list[str] = []
    checked = 0
    for p in paths:
        try:
            with open(p, encoding="utf-8") as fh:
                docs = [d for d in yaml.safe_load_all(fh) if d]
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{p}: {exc}")
            continue
        for d in docs:
            for name, spec in pod_specs(d):
                checked += 1
                errors.extend(f"{p}: {e}" for e in check(name, spec))
    for e in errors:
        print("FAIL", e)
    print(f"checked {checked} pod spec(s), {len(errors)} violation(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
