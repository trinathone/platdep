#!/usr/bin/env python3
"""platdep: offline parentage check for platform-specific npm packages.

Reads a package-lock.json (v2/v3) and asks, for every package whose name
carries a platform suffix (-win32-x64, -linux-arm64-gnu, ...): does another
lockfile entry declare it under optionalDependencies, and does that parent
belong to the same family? A platform binary with no valid parent is a signal
to review, never a verdict of "malicious".

Stdlib only, no network, no registry lookups, no installed-tree check.
"""

import argparse
import json
import re
import sys

OSES = ("win32", "darwin", "linux", "freebsd", "openbsd", "android", "sunos", "aix")
ARCHES = ("x64", "arm64", "ia32", "arm", "armv7", "ppc64", "s390x", "loong64", "riscv64")
LIBCS = ("msvc", "gnu", "musl")

_SUFFIX_RE = re.compile(
    r"-(?:%s)-(?:%s)(?:-(?:%s))?$" % ("|".join(OSES), "|".join(ARCHES), "|".join(LIBCS))
)

# The @scope/<os>-<arch> shape (e.g. @esbuild/linux-x64) has no dash
# before the OS because the whole base is the suffix.
_BARE_SUFFIX_RE = re.compile(
    r"^(?:%s)-(?:%s)(?:-(?:%s))?$" % ("|".join(OSES), "|".join(ARCHES), "|".join(LIBCS))
)

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
INTEGRITY_PREFIX_LEN = 12


class LockfileError(Exception):
    """Raised when the lockfile cannot be used (maps to exit code 2)."""


def parse_lockfile(path):
    """Load a lockfile and return its 'packages' mapping."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        raise LockfileError("lockfile not found: %s" % path)
    except json.JSONDecodeError as exc:
        raise LockfileError("%s is not valid JSON: %s" % (path, exc))
    except UnicodeDecodeError as exc:
        raise LockfileError("%s is not valid UTF-8 text: %s" % (path, exc))
    except OSError as exc:
        raise LockfileError("cannot read %s: %s" % (path, exc.strerror or exc))
    if not isinstance(data, dict):
        raise LockfileError("%s: top level is not a JSON object" % path)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        raise LockfileError(
            "%s has no 'packages' section (lockfile v2/v3 required; "
            "lockfileVersion 1 is not supported)" % path
        )
    return packages


def _split_scope(name):
    """Return (scope, base); scope is '' for unscoped names."""
    if name.startswith("@") and "/" in name:
        scope, _, base = name.partition("/")
        return scope, base
    return "", name


def is_platform_package(name):
    """True when the name part after the scope ends in a platform suffix."""
    if not isinstance(name, str):
        return False
    scope, base = _split_scope(name)
    match = _SUFFIX_RE.search(base)
    if not match:
        # Bare shape: the whole base is the suffix (@esbuild/linux-x64).
        if _BARE_SUFFIX_RE.match(base):
            return bool(scope)
        return False
    # A stem must remain, except for the @scope/<os>-<arch> shape
    # (e.g. @esbuild/linux-x64) where the scope itself is the stem.
    return match.start() > 0 or bool(scope)


def platform_stem(name):
    """Strip the platform suffix; names without one are returned unchanged."""
    if not is_platform_package(name):
        return name
    scope, base = _split_scope(name)
    stripped = _SUFFIX_RE.sub("", base)
    if stripped == base:
        stripped = _BARE_SUFFIX_RE.sub("", base)
    if not stripped and scope:
        return scope
    return "%s/%s" % (scope, stripped) if scope else stripped


stem = platform_stem


def family_key(name):
    """Family identity of a name: the unscoped part of its stem.

    @swc/core -> core, @rollup/rollup -> rollup, @esbuild (stem of
    @esbuild/linux-x64) -> esbuild, watchmen-cli -> watchmen-cli.
    Two names are the same family when their keys match.
    """
    scope, base = _split_scope(name)
    if scope:
        return base if base else scope[1:]
    if name.startswith("@"):
        # A bare scope used as a stem (@esbuild, from @esbuild/linux-x64).
        return name[1:]
    return name


def entry_name(key, entry):
    """Package name for a 'packages' key such as node_modules/a/node_modules/b."""
    if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"]:
        return entry["name"]
    marker = "node_modules/"
    idx = key.rfind(marker)
    if idx == -1:
        return key
    return key[idx + len(marker):]


def _display_name(key, entry):
    if key == "":
        if isinstance(entry, dict) and isinstance(entry.get("name"), str) and entry["name"]:
            return entry["name"]
        return "(root)"
    return entry_name(key, entry)


def find_parents(packages, name):
    """Sorted unique names of entries that list `name` under optionalDependencies."""
    parents = set()
    for key, entry in packages.items():
        if not isinstance(entry, dict):
            continue
        if key != "" and entry_name(key, entry) == name:
            continue
        opt = entry.get("optionalDependencies")
        if isinstance(opt, dict) and name in opt:
            parents.add(_display_name(key, entry))
    return sorted(parents)


def families_match(parent, child):
    """True when the parent belongs to the same family as the platform child.

    Compared on family keys, not scopes: @swc/core does NOT vouch for
    @swc/anyformat-image-win32-ia32-msvc (keys core vs anyformat-image),
    while unscoped rollup DOES vouch for @rollup/rollup-linux-x64-gnu
    (keys rollup vs rollup) and esbuild DOES vouch for @esbuild/linux-x64
    (keys esbuild vs esbuild).
    """
    return family_key(platform_stem(parent)) == family_key(platform_stem(child))


def platform_entries(packages):
    """Yield (name, version, entry) for every platform package, sorted."""
    found = []
    for key, entry in packages.items():
        if key == "" or not isinstance(entry, dict):
            continue
        name = entry_name(key, entry)
        if is_platform_package(name):
            version = entry.get("version")
            found.append((name, str(version) if version is not None else "unknown", key, entry))
    found.sort(key=lambda item: (item[0], item[1], item[2]))
    return [(n, v, e) for n, v, _, e in found]


def _finding(name, version, kind, severity, parent, detail):
    return {
        "package": name,
        "version": version,
        "kind": kind,
        "severity": severity,
        "parent": parent,
        "detail": detail,
    }


def parse_allow_spec(spec):
    """Parse one --allow value of the form parent:stem.

    Example: '@remotion/renderer:@remotion/compositor' allows the renderer
    to vouch for every @remotion/compositor platform binary. Returns a
    (parent, stem) pair, or raises ValueError on a bad format.
    """
    if not isinstance(spec, str) or ":" not in spec:
        raise ValueError("--allow expects parent:stem, got %r" % (spec,))
    parent, _, stem = spec.partition(":")
    parent = parent.strip()
    stem = stem.strip()
    if not parent or not stem:
        raise ValueError("--allow expects parent:stem, got %r" % (spec,))
    return (parent, stem)


def is_allowed(allowlist, parent, name):
    """True when an allowlist pair covers this parent claiming this binary."""
    if not allowlist:
        return False
    stem = platform_stem(name)
    return any(p == parent and s == stem for p, s in allowlist)


def check_entry(packages, name, version, entry, allowlist=None):
    """Return the findings for a single platform package entry."""
    findings = []
    parents = find_parents(packages, name)
    valid = [p for p in parents if families_match(p, name)]
    invalid = [p for p in parents if p not in valid]
    allowed = [p for p in parents if is_allowed(allowlist, p, name)]
    first_valid = valid[0] if valid else (allowed[0] if allowed else None)

    if not valid and not allowed:
        if parents:
            detail = "no parent from the same family declares it (claimed only by %s)" % (
                ", ".join(invalid)
            )
        else:
            detail = "no lockfile entry lists it under optionalDependencies"
        findings.append(_finding(name, version, "ORPHAN", "CRITICAL", None, detail))

    for parent in invalid:
        if parent in allowed:
            continue
        findings.append(
            _finding(
                name, version, "FAMILY-MISMATCH", "HIGH", parent,
                "claimed by %s, whose family stem is %s, expected %s"
                % (parent, platform_stem(parent), platform_stem(name)),
            )
        )

    integrity = entry.get("integrity")
    if not isinstance(integrity, str) or not integrity:
        findings.append(
            _finding(name, version, "NO-INTEGRITY", "HIGH", first_valid,
                     "entry has no integrity hash")
        )

    resolved = entry.get("resolved")
    if resolved is not None:
        if not (isinstance(resolved, str) and re.match(r"https?://", resolved, re.I)):
            shown = resolved if isinstance(resolved, str) else repr(resolved)
            findings.append(
                _finding(name, version, "NON-REGISTRY-RESOLVED", "MEDIUM", first_valid,
                         "resolved is not an http/https URL: %s" % shown)
            )

    if entry.get("hasInstallScript") is True:
        findings.append(
            _finding(name, version, "INSTALL-SCRIPT", "MEDIUM", first_valid,
                     "platform binary runs an install script")
        )
    return findings


def audit(packages, allowlist=None):
    """Return the list of finding dicts for every platform package."""
    findings = []
    for name, version, entry in platform_entries(packages):
        findings.extend(check_entry(packages, name, version, entry, allowlist))
    findings.sort(key=lambda f: (f["package"], f["version"], SEVERITY_RANK[f["severity"]], f["kind"]))
    return findings


def short_integrity(entry):
    """First 12 chars of the integrity value; never the full hash."""
    integrity = entry.get("integrity")
    if isinstance(integrity, str) and integrity:
        return integrity[:INTEGRITY_PREFIX_LEN]
    return None


def format_report(packages, findings, quiet=False, allowlist=None):
    """Build the human-readable report as a list of lines."""
    lines = []
    entries = platform_entries(packages)
    for name, version, entry in entries:
        mine = [f for f in findings if f["package"] == name and f["version"] == version]
        parents = find_parents(packages, name)
        allowed = [p for p in parents if is_allowed(allowlist, p, name)]
        prefix = short_integrity(entry)
        extras = []
        if parents:
            extras.append("parent: %s" % ", ".join(parents))
        if allowed:
            extras.append("allowed by %s" % ", ".join(allowed))
        if prefix:
            extras.append("integrity: %s..." % prefix)
        tail = "  (%s)" % "; ".join(extras) if extras else ""
        if not mine:
            if not quiet:
                lines.append("%s %s  CLEAN%s" % (name, version, tail))
            continue
        lines.append("%s %s  %d finding(s)%s" % (name, version, len(mine), tail))
        for f in mine:
            lines.append("  [%s] %s: %s" % (f["severity"], f["kind"], f["detail"]))
    if not quiet:
        lines.append(
            "%d platform package(s) checked, %d finding(s)" % (len(entries), len(findings))
        )
    return lines


def build_parser():
    parser = argparse.ArgumentParser(
        prog="platdep",
        description="Check that every platform-specific package in a package-lock.json "
        "has a parent that declares it under optionalDependencies.",
    )
    parser.add_argument("lockfile", nargs="?", default="package-lock.json",
                        help="path to package-lock.json (default: ./package-lock.json)")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="print findings as JSON")
    parser.add_argument("--quiet", action="store_true",
                        help="print only findings, no clean lines")
    parser.add_argument("--strict", action="store_true",
                        help="same behavior as default (any finding exits 1); kept for CI parity")
    parser.add_argument("--allow", action="append", default=[], metavar="PARENT:STEM",
                        help="allow a sibling package to vouch for a platform binary, "
                        "e.g. --allow @remotion/renderer:@remotion/compositor; repeatable")
    return parser


def main(argv=None):
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    try:
        allowlist = [parse_allow_spec(spec) for spec in args.allow]
    except ValueError as exc:
        print("platdep: error: %s" % exc, file=sys.stderr)
        return 2
    try:
        packages = parse_lockfile(args.lockfile)
    except LockfileError as exc:
        print("platdep: error: %s" % exc, file=sys.stderr)
        return 2
    findings = audit(packages, allowlist)
    if args.as_json:
        print(json.dumps(findings, indent=2))
    else:
        for line in format_report(packages, findings, quiet=args.quiet, allowlist=allowlist):
            print(line)
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
