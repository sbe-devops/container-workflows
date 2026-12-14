#!/usr/bin/env python3
"""tests/pins.py — every `uses:` in .github/ is pinned to something that cannot move.

Allowed:
  ./local/path                                   this repo, at the caller's commit
  sbe-devops/<repo>[/path]@vX.Y.Z                SBE's own, whose v* tags the org ruleset
                                                 `org-release-tags-immutable` forbids moving
  <owner>/<repo>[/path]@<40 hex> # vX.Y.Z        anyone else's, by commit, with the version named

Refused: a floating tag (`@v6`), a branch, a short SHA, a SHA with no version comment, and an
SBE ref that isn't an exact release tag.

Self-test: `--self-test` runs the matcher on fixed good and bad lines, so a matcher that
accepts everything fails here instead of passing CI.

`--resolve`: also checks every third-party pin against its upstream. `git ls-remote` reads the tag
named in the `# vX.Y.Z` comment, peels an annotated tag to its commit, and requires that commit to
equal the pinned SHA. So a SHA with a plausible but wrong comment (or a SHA from a fork) fails.
Needs network (public repos, no token). CE-2026-12-14-03.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$")
OK = [
    re.compile(r"^\./\S+$"),
    re.compile(r"^sbe-devops/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@v\d+\.\d+\.\d+$"),
]
THIRD = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^\s+#\s+v\d+\.\d+\.\d+\b")


def bad(ref: str, rest: str) -> str | None:
    if any(p.match(ref) for p in OK):
        return None
    if THIRD.match(ref):
        if ref.startswith("sbe-devops/"):
            return "SBE's own actions pin an exact release tag, not a SHA"
        return None if VERSION_COMMENT.match(rest) else "a SHA pin needs a `# vX.Y.Z` comment"
    return "not pinned to a commit (third-party) or an exact release tag (sbe-devops)"


def self_test() -> int:
    good = [
        "      - uses: ./.github/actions/x",
        "        uses: sbe-devops/security-actions/.github/actions/scan@v0.4.1",
        "        uses: sbe-devops/gh-setup-crane@v0.1.0",
        "        uses: aws-actions/amazon-ecr-login@7290e214a610b32bc0eef81748948b6d466a8783 # v2.2.0",
        "      - uses: release-drafter/release-drafter/autolabeler@d1a19e60e81a7e650d00a7de9277f87e439117ea # v7.11.0",
    ]
    badl = [
        "        uses: actions/checkout@v6",
        "        uses: actions/checkout@main",
        "        uses: actions/checkout@d23441a",
        "        uses: actions/checkout@d23441a # v6.1.0",
        "        uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803",
        "        uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # latest",
        "        uses: sbe-devops/security-actions/.github/actions/scan@v0",
        "        uses: sbe-devops/security-actions/.github/actions/scan@main",
        "        uses: sbe-devops/gh-setup-crane@d23441a48e516b6c34aea4fa41551a30e30af803 # v0.1.0",
        "        uses: docker://alpine:3",
    ]
    wrong = 0
    for line, want in [(g, False) for g in good] + [(b, True) for b in badl]:
        m = USES.match(line)
        got = m is not None and bad(m.group(1), m.group(2)) is not None
        if got != want:
            wrong += 1
            print(f"🔴 self-test: {'accepted' if want else 'refused'} {line.strip()}")
    n = len(good) + len(badl)
    print(f"pins self-test: {n - wrong}/{n} lines decided as expected")
    return 1 if wrong else 0


def resolve(owner_repo: str, tag: str) -> str | None:
    """The commit the tag names upstream, annotated tags peeled; None if the tag doesn't exist."""
    try:
        out = subprocess.run(["git", "ls-remote", "--tags", f"https://github.com/{owner_repo}.git",
                              f"refs/tags/{tag}", f"refs/tags/{tag}^{{}}"],
                             capture_output=True, text=True, timeout=60, check=True).stdout
    except (subprocess.SubprocessError, OSError) as e:
        raise SystemExit(f"::error::git ls-remote {owner_repo} {tag} failed: {e}")
    refs = dict((r, s) for s, r in (l.split("\t") for l in out.splitlines() if "\t" in l))
    return refs.get(f"refs/tags/{tag}^{{}}") or refs.get(f"refs/tags/{tag}")


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        return self_test()
    do_resolve = "--resolve" in argv
    argv = [a for a in argv if a != "--resolve"]
    root = pathlib.Path(argv[0] if argv else ".")
    files = sorted(p for p in (root / ".github").rglob("*") if p.suffix in (".yml", ".yaml"))
    found = checked = 0
    resolved: dict[tuple[str, str], str | None] = {}
    for f in files:
        for i, line in enumerate(f.read_text().splitlines(), 1):
            m = USES.match(line)
            if not m:
                continue
            checked += 1
            why = bad(m.group(1), m.group(2))
            if why:
                found += 1
                print(f"::error file={f.relative_to(root)},line={i}::{m.group(1)}: {why}")
            elif do_resolve and THIRD.match(m.group(1)):
                ref, sha = m.group(1).split("@")
                owner_repo = "/".join(ref.split("/")[:2])
                tag = VERSION_COMMENT.match(m.group(2)).group(0).split("#")[1].strip()
                key = (owner_repo, tag)
                if key not in resolved:
                    resolved[key] = resolve(owner_repo, tag)
                if resolved[key] != sha:
                    found += 1
                    print(f"::error file={f.relative_to(root)},line={i}::{m.group(1)}: the comment says {tag}, "
                          f"but {owner_repo}'s {tag} is {resolved[key] or 'not a tag there'}")
    if checked == 0:
        print("::error::read no `uses:` at all; the scan is broken")
        return 1
    if found:
        print(f"{found} unpinned `uses:` of {checked}")
        return 1
    extra = f"; {len(resolved)} upstream tag(s) resolved, each equal to its pin" if do_resolve else ""
    print(f"✓ all {checked} `uses:` pinned ({len(files)} file(s)){extra}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
