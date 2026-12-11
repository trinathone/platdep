# platdep

### Four fake npm packages were called "fully compromised" by GitHub. Your lockfile may list one right now, and it looks completely normal.

`platdep` reads your `package-lock.json` and asks one question about every platform binary in it: which package declares you?

One Python file. Standard library only. No network, no registry calls, no AI, no account. It runs in well under a second.

```sh
python3 platdep.py package-lock.json
```

---

## What happened

On December 6, 2026, GitHub published four malware advisories for npm packages:

| Package | Version | Downloads a month |
|---|---|---|
| `watchmen-cli-win32-x64` | 3.2.1 | ~35,000 |
| `@superbased/observer-linux-arm64` | 1.40.0 | ~3,500 |
| `@rstackjs/cli-win32-ia32-msvc` | 0.10.0 | ~1,500 |
| `@swc/anyformat-image-win32-ia32-msvc` | 0.2.0 | ~757 |

That is about 40,000 downloads a month combined. GitHub's wording: any computer with these installed should be considered **fully compromised**. There are **no patched versions**.

And it did not stop there. On December 9, four more npm malware advisories landed. On December 10 came `@highflame/overwatch-linux-x64` and the `@reason-machines/cli` platform family.

## Why a lockfile does not warn you

Each fake name copies a trusted family and adds a platform suffix. In a lockfile it looks like any normal optional binary:

```
@swc/anyformat-image-win32-ia32-msvc
```

Real platform binaries always have a parent that claims them. `@swc/core-win32-x64-msvc` is listed under `@swc/core`'s `optionalDependencies`. Esbuild lists `@esbuild/linux-x64`. Rollup lists its own.

The Dec 6 fakes have no such parent. Nothing in the tree asked for them.

That is a structural tell, not a behavioral one. You do not need a malware verdict to see it. You only need to read the lockfile and check who vouches for each binary.

## What platdep does

For every package in your lockfile whose name ends in a platform suffix (`-win32-x64`, `-linux-arm64-gnu`, `-darwin-arm64`, and so on), it checks that another lockfile entry declares it under `optionalDependencies`, and that the declaring package belongs to the same family.

That is the whole idea: **who is the parent of this binary?**

It also flags a missing integrity hash, a `resolved` value that is not an http/https URL, and a platform binary that runs an install script.

## Install

There is nothing to install.

```sh
# copy one file, that is the whole setup
curl -O https://raw.githubusercontent.com/trinathone/platdep/main/platdep.py
python3 platdep.py
```

Needs Python 3.9 or newer. No dependencies. Or make it executable:

```sh
chmod +x platdep.py
./platdep.py path/to/package-lock.json
```

## Usage

```sh
python3 platdep.py                        # reads ./package-lock.json
python3 platdep.py path/to/package-lock.json
python3 platdep.py --json package-lock.json    # findings as JSON
python3 platdep.py --quiet package-lock.json   # findings only
python3 platdep.py --strict package-lock.json  # CI parity, see below
python3 platdep.py --allow PARENT:STEM package-lock.json  # approve a sibling parent
```

| Flag | What it does |
|---|---|
| `--json` | Prints the findings as a JSON list with package, version, kind, severity, parent, detail |
| `--quiet` | Prints only findings. Clean lines and the summary line are both suppressed, so a clean lockfile prints nothing at all |
| `--strict` | Kept for CI parity with other tools. It behaves exactly like the default: any finding exits 1. There is no separate MEDIUM-only mode |
| `--allow PARENT:STEM` | Lets a named package vouch for the platform binaries of a different family, for example `--allow @remotion/renderer:@remotion/compositor`. Repeatable. It waives only `ORPHAN` and `FAMILY-MISMATCH`, and only for a parent that really declares the binary. A malformed value exits 2 |

## What it checks

| Kind | Severity | Meaning |
|---|---|---|
| `ORPHAN` | CRITICAL | No lockfile entry from the same family lists this platform package under `optionalDependencies` |
| `FAMILY-MISMATCH` | HIGH | Something claims it, but from an unrelated family |
| `NO-INTEGRITY` | HIGH | The entry has no `integrity` hash |
| `NON-REGISTRY-RESOLVED` | MEDIUM | `resolved` is a git, file, or link value, not an http/https URL |
| `INSTALL-SCRIPT` | MEDIUM | The platform binary has `hasInstallScript` set |

A package claimed only by an unrelated family is reported twice: once as `ORPHAN` and once as `FAMILY-MISMATCH`. Non-platform packages are never flagged.

## Example: a lockfile with an orphan

Real output from the fixtures in this repo. `@swc/core` has two real binaries, both declared. The fake `@swc/anyformat-image-win32-ia32-msvc` sits in the `@swc` scope but nothing declares it.

```sh
python3 platdep.py tests/fixtures/orphan.json
```

```
@swc/anyformat-image-win32-ia32-msvc 0.2.0  1 finding(s)  (integrity: sha512-aaaaa...)
  [CRITICAL] ORPHAN: no lockfile entry lists it under optionalDependencies
@swc/core-linux-x64-gnu 1.5.0  CLEAN  (parent: @swc/core; integrity: sha512-aaaaa...)
@swc/core-win32-x64-msvc 1.5.0  CLEAN  (parent: @swc/core; integrity: sha512-aaaaa...)
3 platform package(s) checked, 1 finding(s)
```

Exit code 1. Note that sharing the `@swc` scope does not help the fake: family matching compares the name stem (`core` versus `anyformat-image`), not just the scope.

The report never prints a full integrity hash, only the first 12 characters.

## When a sibling package is the real parent

Found on a real repo: `@remotion/renderer` declares the `@remotion/compositor` platform binaries as its `optionalDependencies`. The strict family check compares name stems, `renderer` versus `compositor`, so it flagged all seven binaries as `ORPHAN` plus `FAMILY-MISMATCH`. The parent is real, it just belongs to a sibling package in the same project.

The fix is one flag:

```sh
python3 platdep.py --allow @remotion/renderer:@remotion/compositor package-lock.json
```

After that, the lockfile reports 0 findings, and the report shows `allowed by @remotion/renderer` next to each binary.

The rule, stated honestly: an allowlist approves a claim that already exists, it cannot invent parentage. If nothing in the lockfile declares a binary, `ORPHAN` still fires even with a matching `--allow` pair. The pair also has to match exactly: the parent name and the binary's stem. Every other finding (missing integrity, non-registry `resolved`, install script) still fires for an allowed binary.

## Example: a clean lockfile

```sh
python3 platdep.py tests/fixtures/clean.json
```

```
@esbuild/linux-x64 0.21.0  CLEAN  (parent: esbuild; integrity: sha512-aaaaa...)
@esbuild/win32-x64 0.21.0  CLEAN  (parent: esbuild; integrity: sha512-aaaaa...)
@swc/core-darwin-arm64 1.5.0  CLEAN  (parent: @swc/core; integrity: sha512-aaaaa...)
@swc/core-linux-x64-gnu 1.5.0  CLEAN  (parent: @swc/core; integrity: sha512-aaaaa...)
@swc/core-win32-x64-msvc 1.5.0  CLEAN  (parent: @swc/core; integrity: sha512-aaaaa...)
5 platform package(s) checked, 0 finding(s)
```

Exit code 0.

## Example: JSON output

```sh
python3 platdep.py --json tests/fixtures/orphan.json
```

```json
[
  {
    "package": "@swc/anyformat-image-win32-ia32-msvc",
    "version": "0.2.0",
    "kind": "ORPHAN",
    "severity": "CRITICAL",
    "parent": null,
    "detail": "no lockfile entry lists it under optionalDependencies"
  }
]
```

Exit code 1. A clean lockfile prints `[]` and exits 0.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean: no findings |
| `1` | Findings: at least one, of any severity |
| `2` | Usage error: file missing, not valid JSON, no `packages` section, or an unsupported lockfile |

Made for hooks and CI:

```sh
python3 platdep.py package-lock.json || echo "review the platform packages above"
```

## Limits, stated honestly

- **npm lockfile v2 and v3 only.** A lockfile with no `packages` section (v1) exits 2. `yarn.lock` and `pnpm-lock.yaml` are not read yet; that is a day 2.
- **No registry lookups.** It never touches the network, so it cannot tell you a package is new, unpopular, or listed in an advisory.
- **No provenance or attestation verification.** It does not check who published a tarball or whether it was built by the claimed source.
- **No installed-tree check.** It reads the lockfile, not `node_modules`. What is on disk may differ.
- **A flagged orphan is a signal to review, never a verdict of "malicious".** There are rare legitimate reasons for a platform-named package with no declaring parent. Look at it; do not assume.
- **Family matching is a name heuristic.** A parent whose family key matches the binary's vouches for it. A malicious package published under a name that matches a real family key and declared by that family's parent would pass. The check finds the structural gap in the Dec 6 style, not every possible attack.
- **`--strict` changes nothing.** It exists for CI parity and is documented as such rather than given an invented meaning.

If you find a flagged package, check the advisory databases and the package's registry page before you decide anything. If it was installed on a machine, treat that machine with the caution GitHub's advisories describe.

## Tests

```sh
python3 -m unittest discover -s tests
```

Standard library `unittest`: suffix detection (scoped, unscoped, every os/arch/libc combination, and names that must not match), parentage and family checks, each finding kind against its own hand-written fixture, the CLI exit codes, `--json`, `--quiet`, and `--strict`, and `--allow` (spec parsing, exact-pair matching, what it waives and what it cannot). Tests are hermetic: no network, temp files only.

## The one-sentence version

Real platform binaries have a parent that claims them; this tool reads your lockfile and tells you which ones do not.

If it catches one thing worth reviewing in your tree, star the repo so the next person finds the tool before the next wave does.
