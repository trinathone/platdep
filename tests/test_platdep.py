"""Tests for platdep: suffix detection, family matching, audit, parsing."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import platdep  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

FAKE = "@swc/anyformat-image-win32-ia32-msvc"


def fixture_path(name):
    return os.path.join(FIXTURES, name)


def load_packages(name):
    return platdep.parse_lockfile(fixture_path(name))


class SuffixDetectionTests(unittest.TestCase):
    def test_platform_names_detected(self):
        names = [
            "@swc/core-win32-x64-msvc",
            "@swc/core-linux-x64-gnu",
            "@swc/core-darwin-arm64",
            "@swc/anyformat-image-win32-ia32-msvc",
            "@superbased/observer-linux-arm64",
            "@rollup/rollup-linux-x64-gnu",
            "@esbuild/linux-x64",
            "@esbuild/win32-x64",
            "watchmen-cli-win32-x64",
            "foo-linux-arm64-musl",
        ]
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(platdep.is_platform_package(name))

    def test_non_platform_names_rejected(self):
        names = ["@swc/core", "esbuild", "linux-headers", "foo-x64", "linux-x64", "left-pad"]
        for name in names:
            with self.subTest(name=name):
                self.assertFalse(platdep.is_platform_package(name))

    def test_non_string_rejected(self):
        self.assertFalse(platdep.is_platform_package(None))
        self.assertFalse(platdep.is_platform_package(42))

    def test_all_os_arch_combinations_unscoped(self):
        oses = ["win32", "darwin", "linux", "freebsd", "openbsd", "android", "sunos", "aix"]
        arches = ["x64", "arm64", "ia32", "arm", "armv7", "ppc64", "s390x", "loong64", "riscv64"]
        for os_name in oses:
            for arch in arches:
                name = "tool-%s-%s" % (os_name, arch)
                with self.subTest(name=name):
                    self.assertTrue(platdep.is_platform_package(name))
                    self.assertEqual(platdep.platform_stem(name), "tool")

    def test_all_libcs_scoped(self):
        for libc in ["msvc", "gnu", "musl"]:
            name = "@scope/tool-linux-x64-%s" % libc
            with self.subTest(name=name):
                self.assertTrue(platdep.is_platform_package(name))
                self.assertEqual(platdep.platform_stem(name), "@scope/tool")

    def test_platform_stem_cases(self):
        cases = {
            "@swc/core-win32-x64-msvc": "@swc/core",
            "watchmen-cli-win32-x64": "watchmen-cli",
            "@esbuild/linux-x64": "@esbuild",
            "@rollup/rollup-linux-x64-gnu": "@rollup/rollup",
            "@swc/core": "@swc/core",
            "esbuild": "esbuild",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(platdep.platform_stem(name), expected)


class FamilyMatchTests(unittest.TestCase):
    def test_swc_core_vouches_for_its_own_binary(self):
        self.assertTrue(platdep.families_match("@swc/core", "@swc/core-win32-x64-msvc"))

    def test_swc_core_does_not_vouch_for_anyformat_image(self):
        self.assertFalse(platdep.families_match("@swc/core", FAKE))

    def test_rollup_vouches_for_scoped_binary(self):
        self.assertTrue(platdep.families_match("rollup", "@rollup/rollup-linux-x64-gnu"))

    def test_esbuild_vouches_for_bare_scoped_binary(self):
        self.assertTrue(platdep.families_match("esbuild", "@esbuild/linux-x64"))

    def test_watchmen_cli_vouches_for_unscoped_binary(self):
        self.assertTrue(platdep.families_match("watchmen-cli", "watchmen-cli-win32-x64"))

    def test_unrelated_parent_rejected(self):
        self.assertFalse(platdep.families_match("left-pad", "watchmen-cli-win32-x64"))


class AuditTests(unittest.TestCase):
    def test_clean_has_no_findings(self):
        self.assertEqual(platdep.audit(load_packages("clean.json")), [])

    def test_orphan_single_critical(self):
        findings = platdep.audit(load_packages("orphan.json"))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["kind"], "ORPHAN")
        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertEqual(finding["package"], FAKE)
        self.assertEqual(finding["version"], "0.2.0")

    def test_mismatch_reports_orphan_and_family_mismatch(self):
        findings = platdep.audit(load_packages("mismatch.json"))
        self.assertEqual(len(findings), 2)
        for finding in findings:
            self.assertEqual(finding["package"], FAKE)
        by_kind = {f["kind"]: f for f in findings}
        self.assertEqual(set(by_kind), {"ORPHAN", "FAMILY-MISMATCH"})
        self.assertEqual(by_kind["ORPHAN"]["severity"], "CRITICAL")
        self.assertEqual(by_kind["FAMILY-MISMATCH"]["severity"], "HIGH")
        self.assertEqual(by_kind["FAMILY-MISMATCH"]["parent"], "@swc/core")

    def test_broken_findings(self):
        findings = platdep.audit(load_packages("broken.json"))
        kinds = Counter(f["kind"] for f in findings)
        self.assertEqual(kinds["NO-INTEGRITY"], 1)
        self.assertEqual(kinds["NON-REGISTRY-RESOLVED"], 2)
        self.assertEqual(kinds["INSTALL-SCRIPT"], 1)
        self.assertEqual(kinds["ORPHAN"], 0)
        self.assertEqual(kinds["FAMILY-MISMATCH"], 0)
        self.assertEqual(len(findings), 4)

    def test_broken_severities_and_targets(self):
        findings = platdep.audit(load_packages("broken.json"))
        by_kind = {}
        for f in findings:
            by_kind.setdefault(f["kind"], []).append(f)
        self.assertEqual(by_kind["NO-INTEGRITY"][0]["severity"], "HIGH")
        self.assertEqual(by_kind["NO-INTEGRITY"][0]["package"], "@swc/core-win32-x64-msvc")
        self.assertEqual(by_kind["INSTALL-SCRIPT"][0]["severity"], "MEDIUM")
        self.assertEqual(
            by_kind["INSTALL-SCRIPT"][0]["package"], "@rollup/rollup-linux-x64-gnu"
        )
        resolved = by_kind["NON-REGISTRY-RESOLVED"]
        self.assertTrue(all(f["severity"] == "MEDIUM" for f in resolved))
        self.assertEqual(
            sorted(f["package"] for f in resolved),
            ["@esbuild/linux-x64", "lightningcss-linux-x64-gnu"],
        )
        details = " ".join(f["detail"] for f in resolved)
        self.assertIn("git+https://github.com/evil/x.git", details)
        self.assertIn("file:../local.tgz", details)

    def test_check_entry_on_clean_package(self):
        packages = load_packages("clean.json")
        entry = packages["node_modules/@swc/core-win32-x64-msvc"]
        self.assertEqual(
            platdep.check_entry(packages, "@swc/core-win32-x64-msvc", "1.5.0", entry), []
        )


class FindParentsTests(unittest.TestCase):
    def test_clean_platform_entry_has_claiming_parent(self):
        packages = load_packages("clean.json")
        self.assertEqual(
            platdep.find_parents(packages, "@swc/core-win32-x64-msvc"), ["@swc/core"]
        )
        self.assertEqual(platdep.find_parents(packages, "@esbuild/linux-x64"), ["esbuild"])

    def test_orphan_has_no_parents(self):
        packages = load_packages("orphan.json")
        self.assertEqual(platdep.find_parents(packages, FAKE), [])

    def test_mismatch_parent_is_reported(self):
        packages = load_packages("mismatch.json")
        self.assertEqual(platdep.find_parents(packages, FAKE), ["@swc/core"])


class ParseLockfileTests(unittest.TestCase):
    def test_missing_file_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(platdep.LockfileError):
                platdep.parse_lockfile(os.path.join(tmp, "nope.json"))

    def test_no_packages_section_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "package-lock.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"name": "old", "lockfileVersion": 1, "dependencies": {}}, fh)
            with self.assertRaises(platdep.LockfileError):
                platdep.parse_lockfile(path)

    def test_valid_file_returns_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "package-lock.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"lockfileVersion": 3, "packages": {"": {"name": "x"}}}, fh)
            self.assertEqual(platdep.parse_lockfile(path), {"": {"name": "x"}})


def run_main(argv):
    """Run platdep.main(argv); return (exit code, stdout text, stderr text)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = platdep.main(argv)
    return code, out.getvalue(), err.getvalue()


class MainTests(unittest.TestCase):
    def test_clean_exits_0(self):
        code, out, _ = run_main([fixture_path("clean.json")])
        self.assertEqual(code, 0)
        self.assertIn("CLEAN", out)
        self.assertIn("0 finding(s)", out)

    def test_orphan_exits_1(self):
        code, out, _ = run_main([fixture_path("orphan.json")])
        self.assertEqual(code, 1)
        self.assertIn("[CRITICAL] ORPHAN", out)
        self.assertIn(FAKE, out)

    def test_missing_file_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_main([os.path.join(tmp, "nope.json")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not found", err)

    def test_malformed_json_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "package-lock.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{ this is not json")
            code, out, err = run_main([path])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("not valid JSON", err)

    def test_json_output_matches_audit(self):
        code, out, _ = run_main(["--json", fixture_path("orphan.json")])
        self.assertEqual(code, 1)
        printed = json.loads(out)
        expected = platdep.audit(load_packages("orphan.json"))
        self.assertEqual(printed, expected)
        keys = lambda items: {(f["package"], f["kind"], f["severity"]) for f in items}
        self.assertEqual(keys(printed), keys(expected))
        self.assertEqual(keys(printed), {(FAKE, "ORPHAN", "CRITICAL")})

    def test_json_on_clean_is_empty_list(self):
        code, out, _ = run_main(["--json", fixture_path("clean.json")])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [])

    def test_quiet_on_clean_prints_nothing(self):
        code, out, err = run_main(["--quiet", fixture_path("clean.json")])
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertEqual(err, "")

    def test_quiet_on_orphan_still_prints_findings(self):
        code, out, _ = run_main(["--quiet", fixture_path("orphan.json")])
        self.assertEqual(code, 1)
        self.assertIn("[CRITICAL] ORPHAN", out)
        self.assertIn(FAKE, out)
        self.assertNotIn("CLEAN", out)
        self.assertNotIn("checked", out)

    def test_strict_on_orphan_exits_1(self):
        code, _, _ = run_main(["--strict", fixture_path("orphan.json")])
        self.assertEqual(code, 1)

    def test_strict_on_clean_exits_0(self):
        code, _, _ = run_main(["--strict", fixture_path("clean.json")])
        self.assertEqual(code, 0)


ALLOW_PAIR = ("@swc/core", "@swc/anyformat-image")
ALLOW_SPEC = "@swc/core:@swc/anyformat-image"


class AllowlistTests(unittest.TestCase):
    def test_parse_allow_spec_returns_pair(self):
        self.assertEqual(platdep.parse_allow_spec(ALLOW_SPEC), ALLOW_PAIR)
        self.assertEqual(
            platdep.parse_allow_spec("@remotion/renderer:@remotion/compositor"),
            ("@remotion/renderer", "@remotion/compositor"),
        )

    def test_parse_allow_spec_rejects_bad_specs(self):
        for spec in ["nocolon", ":stem", "parent:"]:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    platdep.parse_allow_spec(spec)

    def test_is_allowed_only_for_exact_pair(self):
        allowlist = [ALLOW_PAIR]
        self.assertTrue(platdep.is_allowed(allowlist, "@swc/core", FAKE))
        self.assertFalse(platdep.is_allowed(allowlist, "other-parent", FAKE))
        self.assertFalse(platdep.is_allowed(allowlist, "@swc/core", "@swc/core-win32-x64-msvc"))
        self.assertFalse(platdep.is_allowed([], "@swc/core", FAKE))
        self.assertFalse(platdep.is_allowed(None, "@swc/core", FAKE))

    def test_allow_clears_mismatch_fixture(self):
        packages = load_packages("mismatch.json")
        self.assertEqual(platdep.audit(packages, [ALLOW_PAIR]), [])

    def test_allow_cannot_invent_parentage_on_orphan(self):
        findings = platdep.audit(load_packages("orphan.json"), [ALLOW_PAIR])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["kind"], "ORPHAN")
        self.assertEqual(findings[0]["package"], FAKE)

    def test_allow_leaves_other_findings_untouched(self):
        packages = load_packages("broken.json")
        baseline = platdep.audit(packages)
        allowlist = [("rollup", "@rollup/rollup")]
        findings = platdep.audit(packages, allowlist)
        self.assertEqual(findings, baseline)
        kinds = Counter(f["kind"] for f in findings)
        self.assertEqual(kinds["INSTALL-SCRIPT"], 1)
        self.assertEqual(len(findings), 4)

    def test_main_allow_on_mismatch_exits_0(self):
        code, out, _ = run_main(["--allow", ALLOW_SPEC, fixture_path("mismatch.json")])
        self.assertEqual(code, 0)
        self.assertIn("0 finding(s)", out)
        self.assertIn("allowed by @swc/core", out)

    def test_main_without_allow_on_mismatch_exits_1(self):
        code, _, _ = run_main([fixture_path("mismatch.json")])
        self.assertEqual(code, 1)

    def test_main_bad_allow_spec_exits_2(self):
        code, out, err = run_main(["--allow", "nocolon", fixture_path("mismatch.json")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("--allow", err)


if __name__ == "__main__":
    unittest.main()
