#!/usr/bin/env python3
"""tests/pins.py — every `uses:` in this repo is pinned to something that cannot move.

Allowed:
  ./local/path                                   this repo, at the caller's commit
  sbe-devops/<repo>[/path]@vX.Y.Z                SBE's own, whose v* tags the org ruleset
                                                 `org-release-tags-immutable` forbids moving
  <owner>/<repo>[/path]@<40 hex> # vX.Y.Z        anyone else's, by commit, with the version named

Refused: a floating tag (`@v6`), a branch, a short SHA, a SHA with no version comment, an SBE ref that
isn't an exact release tag, `docker://`, and a `uses` that isn't a plain string.

HOW `uses` IS FOUND (PROOF on #27): the way GitHub reads it. Each workflow and each composite action
(`.github/**/*.y?ml`, and any `action.y?ml` in the repo) is parsed with `yaml.safe_load`, and EVERY mapping is
walked for a `uses` key, so `jobs.<id>.uses`, `steps[*].uses` and a composite's `runs.steps[*].uses` are all
seen, in any spelling YAML allows (flow mappings, quoted keys, a space before the colon). A line regex missed
five such spellings. The source lines are used only to find a pin's `# vX.Y.Z` comment, and a `uses` value
that appears on no line (an alias, a block scalar, an escaped string) fails rather than being guessed at.
A file that doesn't parse fails. A tree with no `uses` at all fails.

`--resolve`: also checks every third-party pin against its upstream. `git ls-remote` reads the tag named in
the `# vX.Y.Z` comment, peels an annotated tag to its commit, and requires that commit to equal the pinned
SHA. Needs network (public repos, no token). CE-2026-12-14-03.

`--self-test`: the decision on fixed good and bad (value, comment) pairs, so a permissive rule fails here.
"""
from __future__ import annotations

import pathlib
import re
import subprocess
import sys

import yaml

OK = [
    re.compile(r"^\./\S*$"),   # `./` alone is valid: the action at the repo's root (single-action repos test themselves so)
    re.compile(r"^sbe-devops/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@v\d+\.\d+\.\d+$"),
]
THIRD = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
VERSION = re.compile(r"#\s+(v\d+\.\d+\.\d+)\b")


def bad(ref: str, comment: str | None) -> str | None:
    """Why `ref` (with the version comment found on its line, if any) is not pinned; None if it is."""
    if any(p.match(ref) for p in OK):
        return None
    if THIRD.match(ref):
        if ref.startswith("sbe-devops/"):
            return "SBE's own actions pin an exact release tag, not a SHA"
        return None if comment else "a SHA pin needs a `# vX.Y.Z` comment"
    return "not pinned to a commit (third-party) or an exact release tag (sbe-devops)"


def uses_values(node, found: list) -> None:
    """Every value of a `uses` key in any mapping, at any depth (as GitHub reads the file)."""
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "uses":
                found.append(v)
            uses_values(v, found)
    elif isinstance(node, list):
        for v in node:
            uses_values(v, found)


def comment_for(ref: str, lines: list[str]) -> tuple[int | None, str | None]:
    """The first line holding `ref` as a whole token, and the `# vX.Y.Z` after it on that line."""
    tok = re.compile(r"(?<![\w./@-])" + re.escape(ref) + r"(?![\w./@-])")
    for i, line in enumerate(lines, 1):
        m = tok.search(line)
        if m:
            v = VERSION.search(line[m.end():])
            return i, (v.group(1) if v else None)
    return None, None


def self_test() -> int:
    sha = "d23441a48e516b6c34aea4fa41551a30e30af803"
    good = [
        ("./.github/actions/x", None),
        ("./", None),
        ("sbe-devops/security-actions/.github/actions/scan@v0.4.1", None),
        ("sbe-devops/gh-setup-crane@v0.1.0", None),
        ("aws-actions/amazon-ecr-login@7290e214a610b32bc0eef81748948b6d466a8783", "v2.2.0"),
        ("release-drafter/release-drafter/autolabeler@d1a19e60e81a7e650d00a7de9277f87e439117ea", "v7.11.0"),
    ]
    badl = [
        ("actions/checkout@v6", None),
        ("actions/checkout@main", None),
        ("actions/checkout@d23441a", None),
        ("actions/checkout@d23441a", "v6.1.0"),
        (f"actions/checkout@{sha}", None),
        ("sbe-devops/security-actions/.github/actions/scan@v0", None),
        ("sbe-devops/security-actions/.github/actions/scan@main", None),
        (f"sbe-devops/gh-setup-crane@{sha}", "v0.1.0"),
        ("docker://alpine:3", None),
        (".", None),
        ("../other/action", None),
    ]
    wrong = 0
    for (ref, c), want in [(g, False) for g in good] + [(b, True) for b in badl]:
        if (bad(ref, c) is not None) != want:
            wrong += 1
            print(f"🔴 self-test: {'accepted' if want else 'refused'} {ref} (comment {c})")
    n = len(good) + len(badl)
    print(f"pins self-test: {n - wrong}/{n} decided as expected")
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


def files_of(root: pathlib.Path) -> list[pathlib.Path]:
    found = {p for p in (root / ".github").rglob("*") if p.suffix in (".yml", ".yaml") and p.is_file()}
    found |= {p for p in root.rglob("action.y*ml") if ".git" not in p.parts and p.is_file()}
    return sorted(found)


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        return self_test()
    do_resolve = "--resolve" in argv
    argv = [a for a in argv if a != "--resolve"]
    root = pathlib.Path(argv[0] if argv else ".")
    files = files_of(root)
    found = checked = 0
    resolved: dict[tuple[str, str], str | None] = {}

    def err(f: pathlib.Path, line: int | None, msg: str) -> None:
        nonlocal found
        found += 1
        loc = f"file={f.relative_to(root)}" + (f",line={line}" if line else "")
        print(f"::error {loc}::{msg}")

    for f in files:
        text = f.read_text()
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError as e:
            err(f, None, f"does not parse as YAML, so its `uses` can't be checked: {str(e).splitlines()[0]}")
            continue
        values: list = []
        uses_values(doc, values)
        lines = text.splitlines()
        for ref in values:
            checked += 1
            if not isinstance(ref, str):
                err(f, None, f"a `uses` that isn't a plain string ({type(ref).__name__}): refused")
                continue
            line, comment = comment_for(ref, lines)
            if line is None:
                err(f, None, f"{ref}: this `uses` value appears on no source line (an alias, block scalar or "
                             f"escaped string?), so its pin can't be read: write it plainly")
                continue
            why = bad(ref, comment)
            if why:
                err(f, line, f"{ref}: {why}")
            elif do_resolve and THIRD.match(ref):
                owner_repo = "/".join(ref.split("@")[0].split("/")[:2])
                sha = ref.split("@")[1]
                key = (owner_repo, comment)
                if key not in resolved:
                    resolved[key] = resolve(owner_repo, comment)
                if resolved[key] != sha:
                    err(f, line, f"{ref}: the comment says {comment}, but {owner_repo}'s {comment} is "
                                 f"{resolved[key] or 'not a tag there'}")
    if checked == 0:
        print("::error::read no `uses` at all; the scan is broken")
        return 1
    if found:
        print(f"{found} problem(s) in {checked} `uses`")
        return 1
    extra = f"; {len(resolved)} upstream tag(s) resolved, each equal to its pin" if do_resolve else ""
    print(f"✓ all {checked} `uses` pinned ({len(files)} file(s)){extra}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
