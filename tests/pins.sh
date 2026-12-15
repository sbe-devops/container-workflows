#!/usr/bin/env bash
# tests/pins.sh [pins.py]: tests/pins.py's verdicts on this repo and on fixture repos (CE-2026-12-14-03).
#   - its self-test (the matcher on fixed good and bad lines);
#   - this repo: every `uses:` pinned, and with --resolve every third-party pin equals its comment's tag upstream;
#   - fixtures it must REFUSE: a floating tag, a pin whose comment names another tag, a SHA with no comment, and
#     a tree with no `uses:` at all (a scan that reads nothing is broken, not clean).
# Needs python3 and network (git ls-remote, public repos, no token).
# shellcheck disable=SC2015  # `cond && ok … || bad …`: ok only prints and counts, it never fails
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
pins="${1:-$here/pins.py}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/pins.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok()  { printf '✅ %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '❌ FAIL  %s\n        %s\n' "$1" "$2"; fail=$((fail + 1)); }

# case <name> <want rc 0|1> <want text> <args…>
case_() {
  local name="$1" want="$2" text="$3"; shift 3
  python3 "$pins" "$@" > "$tmp/out" 2>&1; local rc=$?
  if [ "$want" = 0 ] && [ "$rc" -ne 0 ]; then bad "$name" "want pass, got rc $rc: $(tail -3 "$tmp/out" | tr '\n' ' ' | cut -c1-300)"; return; fi
  if [ "$want" != 0 ] && [ "$rc" -eq 0 ]; then bad "$name" "want refusal, got pass: $(tail -2 "$tmp/out" | tr '\n' ' ')"; return; fi
  grep -qF -- "$text" "$tmp/out" && ok "$name" || bad "$name" "rc $rc as wanted, but no '$text' in: $(tr '\n' ' ' < "$tmp/out" | cut -c1-300)"
}
# fixture <dir> <workflow body>
fixture() { mkdir -p "$tmp/$1/.github/workflows"; printf '%s\n' "$2" > "$tmp/$1/.github/workflows/x.yml"; }

V6=d23441a48e516b6c34aea4fa41551a30e30af803   # actions/checkout v6.1.0 (git ls-remote, peeled)
case_ "S1 the decision's self-test" 0 "decided as expected" --self-test
case_ "R1 this repo: every uses pinned" 0 "uses\` pinned" "$here/.."
case_ "R2 this repo: every third-party pin equals its comment's tag upstream (--resolve)" 0 "each equal to its pin" "$here/.." --resolve

fixture float "jobs:
  a:
    steps:
      - uses: actions/checkout@v6"
case_ "F1 a floating major tag is refused" 1 "not pinned to a commit" "$tmp/float"
fixture wrongtag "jobs:
  a:
    steps:
      - uses: actions/checkout@$V6 # v5.1.0"
case_ "F2 --resolve: a pin whose comment names ANOTHER tag is refused" 1 "the comment says v5.1.0" "$tmp/wrongtag" --resolve
case_ "F2b ...which the plain scan can't see (why --resolve exists)" 0 "pinned" "$tmp/wrongtag"
fixture notag "jobs:
  a:
    steps:
      - uses: actions/checkout@$V6 # v99.0.0"
case_ "F3 --resolve: a comment naming a tag that doesn't exist upstream" 1 "not a tag there" "$tmp/notag" --resolve
fixture nocomment "jobs:
  a:
    steps:
      - uses: actions/checkout@$V6"
case_ "F4 a SHA with no version comment" 1 "needs a \`# vX.Y.Z\` comment" "$tmp/nocomment"
fixture short "jobs:
  a:
    steps:
      - uses: actions/checkout@d23441a # v6.1.0"
case_ "F6 a SHORT SHA, even with a version comment, is refused" 1 "not pinned to a commit" "$tmp/short"
mkdir -p "$tmp/empty/.github/workflows"; printf 'on: push\n' > "$tmp/empty/.github/workflows/x.yml"
case_ "F5 a tree with no uses at all is broken, not clean" 1 "read no \`uses\` at all" "$tmp/empty"
# PROOF on f814f7e: five valid YAML spellings of a floating `uses` that a line regex missed. Each must be refused.
for sp in 'flow|      - { uses: tj-actions/changed-files@v45 }' \
          'flow2|      - {name: x, uses: tj-actions/changed-files@v45}' \
          'dq|      - "uses": tj-actions/changed-files@v45' \
          'space|      - uses : tj-actions/changed-files@v45' \
          'sq|      - '"'"'uses'"'"': tj-actions/changed-files@v45'; do
  n="${sp%%|*}"; l="${sp#*|}"
  fixture "sp-$n" "jobs:
  a:
    steps:
      - uses: actions/checkout@$V6 # v6.1.0
$l"
  case_ "B-$n a floating uses written as: ${l#      - }" 1 "tj-actions/changed-files@v45: not pinned" "$tmp/sp-$n"
done
fixture reusable "jobs:
  a:
    uses: some-org/workflows/.github/workflows/x.yml@v1"
case_ "B-reusable a reusable-workflow job (jobs.<id>.uses) is checked too" 1 "x.yml@v1: not pinned" "$tmp/reusable"
mkdir -p "$tmp/composite"; printf 'runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v6\n' > "$tmp/composite/action.yml"
mkdir -p "$tmp/composite/.github/workflows"; printf 'jobs:\n  a:\n    steps:\n      - uses: ./\n' > "$tmp/composite/.github/workflows/x.yml"
case_ "B-composite a composite action's runs.steps[*].uses (action.yml at the root) is checked" 1 "actions/checkout@v6: not pinned" "$tmp/composite"
fixture broken "jobs:
  a: [unclosed"
case_ "B-unparseable a file that doesn't parse fails, not skipped" 1 "does not parse as YAML" "$tmp/broken"
fixture notstr "jobs:
  a:
    steps:
      - uses: [actions/checkout@v6]"
case_ "B-notstring a uses that isn't a plain string" 1 "isn't a plain string" "$tmp/notstr"
fixture escaped "jobs:
  a:
    steps:
      - uses: \"actions/checkout\\x40$V6\" # v6.1.0"
case_ "B-escaped a uses value that appears on no source line (escaped) is refused" 1 "appears on no source line" "$tmp/escaped"
fixture good "jobs:
  a:
    steps:
      - uses: actions/checkout@$V6 # v6.1.0
      - uses: sbe-devops/gh-setup-crane@v0.1.0
      - uses: ./.github/actions/local
      - uses: ./"
case_ "P1 a correct third-party pin, an SBE release tag, a local action and the repo-root action (./) pass --resolve" 0 "each equal to its pin" "$tmp/good" --resolve

ECR=4e2d8e39d7a39068ab482ed3757ebcfbe06f5e47   # aws-actions/amazon-ecr-login v2.2.1: an ANNOTATED tag (tag object 15fdc379)
fixture annotated "jobs:
  a:
    steps:
      - uses: aws-actions/amazon-ecr-login@$ECR # v2.2.1"
case_ "P2 an annotated tag is peeled to its commit (the pin is the commit, not the tag object)" 0 "each equal to its pin" "$tmp/annotated" --resolve

printf '\npins: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
