#!/usr/bin/env bash
# tests/mutate-pins.sh: each check in tests/pins.py is load-bearing. Every mutant runs on a pristine copy of
# pins.py, must change it (a no-op is a harness defect, not a kill), and must make tests/pins.sh FAIL.
# shellcheck disable=SC2016  # each single-quoted string is a perl program
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXPECTED=14
killed=0 survived=0 defects=0
tmp="$(mktemp -d "${TMPDIR:-/tmp}/pinsmut.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

mutate() { # mutate <name> <perl -0 program>
  local m="$tmp/pins.py"
  cp "$here/pins.py" "$m"
  perl -0pi -e "$2" "$m"
  if cmp -s "$here/pins.py" "$m"; then printf '⚠️  NO-OP     %s\n' "$1"; defects=$((defects + 1)); return; fi
  if bash "$here/pins.sh" "$m" > "$tmp/out" 2>&1; then
    printf '🔴 SURVIVED  %s\n' "$1"; survived=$((survived + 1))
  else
    printf '✅ killed    %s\n' "$1"; grep -E '^❌ FAIL|self-test:' "$tmp/out" | head -2 | sed 's/^/              /'
    killed=$((killed + 1))
  fi
}

mutate "M1 a short SHA counts as pinned"            's/\@\[0-9a-f\]\{40\}\$"\)/\@[0-9a-f]{7,40}\$")/'
mutate "M2 a SHA needs no version comment"           's/return None if comment else "a SHA pin needs a `# vX\.Y\.Z` comment"/return None/'
mutate "M3 any SBE ref is fine (no exact tag)"       's/\@v\\d\+\\\.\\d\+\\\.\\d\+\$"\),\n\]/\@\\S+\$"),\n]/'
mutate "M4 --resolve never compares"                 's/if resolved\[key\] != sha:/if False:/'
mutate "M5 a tag missing upstream is skipped"        's/if resolved\[key\] != sha:/if resolved[key] is not None and resolved[key] != sha:/'
mutate "M6 the annotated tag isn't peeled"           's/return refs\.get\(f"refs\/tags\/\{tag\}\^\{\{\}\}"\) or refs\.get\(f"refs\/tags\/\{tag\}"\)/return refs.get(f"refs\/tags\/{tag}")/'
mutate "M7 a scan that reads nothing passes"         's/    if checked == 0:\n/    if False:\n/'
mutate "M8 problems don't fail the run"              's/    if found:\n        print\(f"\{found\} problem/    if False:\n        print(f"{found} problem/'
mutate "M14 a bare ./ (repo-root action) is refused"    's/re\.compile\(r"\^\\\.\/\\S\*\$"\)/re.compile(r"^\\.\/\\S+\$")/'
# PROOF on f814f7e: `uses` is read as YAML, as GitHub reads it, and anything unreadable fails
mutate "M9 the line regex only (PROOF's 5 spellings)" 's/        values: list = \[\]\n        uses_values\(doc, values\)/        values = [m.group(1) for l in text.splitlines() for m in [re.match(r"^\\s*(?:-\\s+)?uses:\\s*(\\S+)", l)] if m]/'
mutate "M10 a file that doesn't parse is skipped"     's/            err\(f, None, f"does not parse as YAML[^\n]*\n            continue/            continue/'
mutate "M11 a non-string uses is ignored"             's/            if not isinstance\(ref, str\):\n                err\(f, None, f"a `uses` that isn.t a plain string[^\n]*\n                continue/            if not isinstance(ref, str):\n                continue/'
mutate "M12 a value on no line is skipped"            's/                err\(f, None, f"\{ref\}: this `uses` value appears on no source line[^\n]*\n[^\n]*\n                continue/                continue/'
mutate "M13 composite action.yml files aren't scanned" 's/    found \|= \{p for p in root\.rglob\("action\.y\*ml"\)[^\n]*\n//'

ran=$((killed + survived + defects))
printf '\nran %s, killed %s, survived %s, harness defects %s\n' "$ran" "$killed" "$survived" "$defects"
[ "$ran" -eq "$EXPECTED" ] && [ "$survived" -eq 0 ] && [ "$defects" -eq 0 ]
