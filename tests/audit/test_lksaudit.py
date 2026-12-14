"""Unit tests for scripts/audit/python/lksaudit (unittest; also collected by pytest).

Run:  python3 -m pytest tests/audit -q     or     python3 -m unittest discover -s tests/audit
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "audit" / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from fixtures import build_root  # noqa: E402
from lksaudit import checks_kernel, checks_network, checks_system  # noqa: E402,F401
from lksaudit.catalog import compare, load_catalog, parse_param, ver_ge  # noqa: E402
from lksaudit.detect import detect, family_of, parse_os_release  # noqa: E402
from lksaudit.engine import REGISTRY, Context, exit_code, run, select, summarize  # noqa: E402
from lksaudit.host import Host  # noqa: E402
from lksaudit.model import CheckDef, Result, Severity, Status  # noqa: E402
from lksaudit.report import build_report, render_csv, validate  # noqa: E402

RELEASE = "6.1.0-test"
FILE_BASED = ("KSC-*", "KCF-*", "NSC-*", "KRN-001", "KRN-002", "KRN-003", "KRN-010", "KRN-012", "KRN-013",
              "KRN-014", "KRN-015", "KRN-016", "KRN-017", "KRN-020", "KRN-021", "KRN-023", "KRN-030",
              "SYS-001", "SYS-002", "SYS-003", "SYS-004", "SYS-006", "SYS-007", "SYS-008", "SYS-009",
              "SYS-030", "SYS-031", "SYS-032", "SYS-033", "SYS-034", "SYS-040", "SYS-041", "SYS-042",
              "SYS-070", "SYS-071", "SYS-072", "SYS-073", "SYS-074", "SYS-096", "NET-001", "NET-002", "NET-006")


class FixtureCase(unittest.TestCase):
    hardened = True

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.mkdtemp(prefix="lks-test-")
        build_root(Path(cls.tmp), RELEASE, hardened=cls.hardened)
        cls.host = Host(root=cls.tmp, kernel_release=RELEASE, arch="x86_64", force_unprivileged=True)
        cls.ctx = Context(host=cls.host, platform=detect(cls.host), scan_paths=["/etc"])
        cls.catalog = load_catalog()
        cls.results = {r.check.id: r for r in run(cls.ctx, select(cls.catalog, checks=list(FILE_BASED)))}

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def st(self, cid: str) -> Status:
        return self.results[cid].status


class TestCatalog(unittest.TestCase):
    def test_catalog_loads_and_ids_unique(self) -> None:
        cat = load_catalog()
        ids = [c.id for c in cat]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(ids), 100)

    def test_every_custom_check_has_python_implementation(self) -> None:
        missing = [c.id for c in load_catalog() if c.kind == "custom" and c.id not in REGISTRY]
        self.assertEqual(missing, [])

    def test_no_orphan_implementations(self) -> None:
        ids = {c.id for c in load_catalog()}
        self.assertEqual(sorted(set(REGISTRY) - ids), [])

    def test_every_custom_check_has_bash_implementation(self) -> None:
        src = "".join((REPO / p).read_text() for p in ("scripts/audit/kernel.sh", "scripts/audit/system.sh",
                                                         "scripts/network/network-audit.sh"))
        missing = [c.id for c in load_catalog() if c.kind == "custom"
                   and f"check_{c.id.replace('-', '_')}()" not in src]
        self.assertEqual(missing, [])

    def test_data_driven_params_parse(self) -> None:
        for c in load_catalog():
            if c.kind in ("sysctl", "kconfig"):
                p = parse_param(c.param)
                self.assertIn(p.op, ("==", "!=", ">=", "<=", "in", "unset"), c.id)

    def test_every_check_has_rationale_remediation_refs(self) -> None:
        for c in load_catalog():
            self.assertTrue(c.rationale and c.remediation and c.references, c.id)

    def test_compare_and_versions(self) -> None:
        self.assertTrue(compare("2", ">=", "1"))
        self.assertFalse(compare("x", ">=", "1"))
        self.assertTrue(compare("2", "in", "1,2"))
        self.assertTrue(ver_ge("6.8.0", "6.7"))
        self.assertFalse(ver_ge("6.6.12", "6.7"))
        self.assertTrue(ver_ge("6.10", "6.9"))


class TestDetect(unittest.TestCase):
    def test_os_release_parsing_no_eval(self) -> None:
        d = parse_os_release('ID="ubuntu"\nID_LIKE=debian\nNAME=$(touch /tmp/x)\n')
        self.assertEqual(d["ID"], "ubuntu")
        self.assertEqual(d["NAME"], "$(touch /tmp/x)")

    def test_families(self) -> None:
        cases = {("rocky", "rhel centos fedora"): "rhel", ("linuxmint", "ubuntu debian"): "debian",
                 ("opensuse-tumbleweed", "opensuse suse"): "suse", ("manjaro", "arch"): "arch",
                 ("alpine", ""): "alpine", ("amzn", "centos rhel fedora"): "rhel", ("nixos", ""): "nixos",
                 ("weird", "debian"): "debian", ("weird", ""): "unknown"}
        for (i, like), fam in cases.items():
            self.assertEqual(family_of(i, like), fam, i)


class TestHardenedFixture(FixtureCase):
    hardened = True

    def test_no_errors(self) -> None:
        errs = {k: r.detail for k, r in self.results.items() if r.status == Status.ERROR}
        self.assertEqual(errs, {})

    def test_sysctls_pass(self) -> None:
        for cid in ("KSC-001", "KSC-003", "KSC-005", "NSC-001", "NSC-015"):
            self.assertEqual(self.st(cid), Status.PASS, self.results[cid].detail)

    def test_version_gating(self) -> None:
        # DEBUG_CREDENTIALS applies below 6.7; fixture kernel is 6.1 -> evaluated (PASS).
        self.assertEqual(self.st("KCF-022"), Status.PASS)
        # io_uring_disabled sysctl appeared in 6.6 -> N/A on 6.1 even though the file exists.
        self.assertEqual(self.st("KSC-020"), Status.NA)
        # ARM64-only option on x86_64 -> N/A
        self.assertEqual(self.st("KCF-014"), Status.NA)

    def test_renamed_symbol(self) -> None:
        self.assertEqual(self.st("KCF-013"), Status.PASS)
        self.assertIn("MITIGATION_PAGE_TABLE_ISOLATION", self.results["KCF-013"].detail)

    def test_debug_option_flagged_info(self) -> None:
        self.assertEqual(self.st("KCF-033"), Status.FAIL)  # KASAN set
        self.assertEqual(self.results["KCF-033"].check.severity, Severity.INFO)

    def test_ssh_dropin_first_match_wins(self) -> None:
        self.assertEqual(self.st("SYS-030"), Status.PASS)
        self.assertEqual(self.st("SYS-031"), Status.PASS)

    def test_kernel_and_accounts(self) -> None:
        for cid in ("KRN-010", "KRN-013", "KRN-014", "KRN-015", "KRN-020", "KRN-023", "KRN-030",
                    "SYS-001", "SYS-009", "SYS-040", "SYS-070", "SYS-074", "SYS-096", "NET-002", "NET-006"):
            self.assertEqual(self.st(cid), Status.PASS, f"{cid}: {self.results[cid].detail}")


class TestWeakFixture(FixtureCase):
    hardened = False

    def test_expected_failures(self) -> None:
        for cid in ("KSC-001", "NSC-001", "KRN-010", "KRN-015", "KRN-020", "KRN-030",
                    "SYS-001", "SYS-006", "SYS-009", "SYS-030", "SYS-040", "SYS-070", "SYS-071", "SYS-074",
                    "SYS-096"):
            self.assertEqual(self.st(cid), Status.FAIL, f"{cid}: {self.results[cid].detail}")

    def test_warnings(self) -> None:
        self.assertEqual(self.st("KSC-003"), Status.WARN)  # kptr_restrict=1 is the alt value
        self.assertEqual(self.st("SYS-007"), Status.WARN)
        self.assertEqual(self.st("NET-002"), Status.WARN)
        self.assertEqual(self.st("NET-006"), Status.WARN)

    def test_taint_decoding(self) -> None:
        d = self.results["KRN-020"].detail
        self.assertIn("O:out-of-tree", d)
        self.assertIn("E:unsigned", d)


class TestScoring(unittest.TestCase):
    def _r(self, sev: str, st: Status) -> Result:
        c = CheckDef("TST-001", "kernel", Severity(sev), "0", "custom", "", "t", "r", "m", ["x"])
        return Result(c, st, "")

    def test_formula(self) -> None:
        s = summarize([self._r("high", Status.PASS), self._r("high", Status.FAIL),
                       self._r("low", Status.WARN), self._r("medium", Status.SKIPPED), self._r("info", Status.FAIL)])
        # earned = 2*6 + 1 = 13 ; possible = 12+12+2 = 26 -> 50.0 ; lost = 6 -> coverage 26/32
        self.assertEqual(s.score, 50.0)
        self.assertEqual(s.coverage, 81.2)
        self.assertEqual(s.worst_failed_severity, "high")
        self.assertEqual(exit_code(s), 2)
        self.assertEqual(exit_code(s, "critical"), 0)

    def test_info_only_failure_exit_zero(self) -> None:
        s = summarize([self._r("info", Status.FAIL)])
        self.assertIsNone(s.score)
        self.assertEqual(exit_code(s), 0)

    def test_low_failure_exit_one(self) -> None:
        s = summarize([self._r("low", Status.FAIL), self._r("high", Status.PASS)])
        self.assertEqual(exit_code(s), 1)
        self.assertEqual(exit_code(s, "medium"), 0)


class TestReport(FixtureCase):
    def test_schema_valid_and_csv(self) -> None:
        res = list(self.results.values())
        rep = build_report(self.ctx.platform, res, summarize(res), hostname="h", generated_at="2026-01-01T00:00:00Z")
        self.assertEqual(validate(rep), [])
        csv_text = render_csv(rep)
        self.assertTrue(csv_text.startswith("id,module,severity,status"))
        self.assertEqual(len(csv_text.strip().splitlines()), len(res) + 1)

    def test_schema_rejects_bad(self) -> None:
        res = list(self.results.values())
        rep = build_report(self.ctx.platform, res, summarize(res), hostname="h", generated_at="2026-01-01T00:00:00Z")
        rep["results"][0]["status"] = "MAYBE"
        rep["summary"]["score"] = 120
        errs = validate(rep)
        self.assertTrue(any("MAYBE" in e for e in errs))
        self.assertTrue(any("120" in e for e in errs))


@unittest.skipUnless(shutil.which("bash"), "bash required")
class TestBashParity(unittest.TestCase):
    """Bash and Python must produce the same status for file-based checks on the same fixture."""

    def test_parity(self) -> None:
        for hardened in (True, False):
            with tempfile.TemporaryDirectory(prefix="lks-par-") as tmp:
                build_root(Path(tmp), RELEASE, hardened=hardened)
                env = {**os.environ, "LKS_KERNEL_RELEASE": RELEASE, "LKS_ARCH": "x86_64", "LKS_HOSTNAME": "h"}
                cp = subprocess.run([str(REPO / "scripts/audit/lks-audit"), "--root", tmp, "--unprivileged",
                                     "-q", "-f", "json", "--scan-paths", "/etc", "-c", ",".join(FILE_BASED)],
                                    capture_output=True, text=True, env=env, check=False)
                self.assertIn(cp.returncode, (0, 1, 2), cp.stderr)
                bash = {r["id"]: r for r in json.loads(cp.stdout)["results"]}
                self.assertEqual(validate(json.loads(cp.stdout)), [])
                host = Host(root=tmp, kernel_release=RELEASE, arch="x86_64", force_unprivileged=True)
                ctx = Context(host=host, platform=detect(host), scan_paths=["/etc"])
                py = {r.check.id: r for r in run(ctx, select(load_catalog(), checks=list(FILE_BASED)))}
                diff = {k: (bash[k]["status"], py[k].status.value) for k in py
                        if bash[k]["status"] != py[k].status.value}
                self.assertEqual(diff, {}, f"hardened={hardened}")
                self.assertEqual(json.loads(cp.stdout)["summary"]["score"], summarize(list(py.values())).score)


if __name__ == "__main__":
    unittest.main()
