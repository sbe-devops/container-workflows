#!/usr/bin/env bash
# tests/mutate-verify-signatures.sh: each check in verify-signatures.yml is load-bearing. Every mutant runs
# on a pristine copy of the workflow, must change it (a no-op is a harness defect, not a kill), must still
# parse as YAML, and must make tests/verify-signatures.sh FAIL. Needs perl and python3 with PyYAML.
# shellcheck disable=SC2016  # each single-quoted string is a perl program; its $ belong to the workflow
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wf="$here/../.github/workflows/verify-signatures.yml"
EXPECTED=21
killed=0 survived=0 defects=0
tmp="$(mktemp -d "${TMPDIR:-/tmp}/vsigmut.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

mutate() { # mutate <name> <perl -0 program>
  local m="$tmp/m.yml"
  cp "$wf" "$m"
  perl -0pi -e "$2" "$m"
  if cmp -s "$wf" "$m"; then printf '⚠️  NO-OP     %s\n' "$1"; defects=$((defects + 1)); return; fi
  if ! python3 -c 'import sys,yaml;yaml.safe_load(open(sys.argv[1]))' "$m" 2>/dev/null; then
    printf '⚠️  INVALID   %s\n' "$1"; defects=$((defects + 1)); return
  fi
  if bash "$here/verify-signatures.sh" "$m" > "$tmp/out" 2>&1; then
    printf '🔴 SURVIVED  %s\n' "$1"; survived=$((survived + 1))
  else
    printf '✅ killed    %s\n' "$1"; grep -E '^❌ FAIL' "$tmp/out" | head -2 | sed 's/^/              /'
    killed=$((killed + 1))
  fi
}

mutate "V1  identity by regexp"                  's/\["--certificate-identity", ident,/["--certificate-identity-regexp", ident,/'
mutate "V2  the attestation is never checked"    's/ok_att, e2 = run\(\["verify-attestation".*?\n/ok_att, e2 = True, ""\n/'
mutate "V3  the issuer is not the mapped one"    's/"--certificate-oidc-issuer", i\["issuer"\]/"--certificate-oidc-issuer", "https:\/\/token.actions.githubusercontent.com"/'
mutate "V4  only the first identity is tried"    's/for ident in i\["identities"\]:/for ident in i["identities"][:1]:/'
mutate "V5  verified=true despite failures"      's/          if bad:\n/          if False:\n/'
mutate "F1  banned digests are ignored"          's/if d in banned:/if False:/'
mutate "F2  an unmapped image is dropped silently" 's/err\(f"\{where\}: \{repo\} is not in the signer map"\)/pass/'
mutate "F3  zero images passes the find step"    's/if not found and not errors:/if False:/'
mutate "F4  a tag-only image: is not refused"    's/if not r or not r\.group\("digest"\):/if False:/'
mutate "F5  a path matching nothing is ignored"  's/if not hit:/if False:/'
mutate "F6  the signer-map shape is not checked" 's/if not isinstance\(s, dict\) or set\(s\) not in \(\{"issuer", "identities"\}, \{"issuer", "identities", "repository"\}\):/if not isinstance(s, dict) or not {"issuer", "identities"} <= set(s):/'
mutate "V6  the layout is left to cosign's default" 's/          LAYOUT = \["--new-bundle-format=false", "--experimental-oci11=false"\]/          LAYOUT = []/'
mutate "F7  a GitHub identity's shape is not checked" 's/elif s\.get\("issuer"\) == GITHUB_ISSUER:/elif False:/'
mutate "F8  the image key is line-anchored again"  's/IMAGE_KEY = re\.compile\(r"""\(\?<!\[\\w\.-\]\)/IMAGE_KEY = re.compile(r"""^\\s*(?:-\\s+)?(?<![\\w.-])/'
mutate "F9  an empty image value is accepted"    's/                  if not val:\n                      err\(f"\{f\}:\{n\}: an image key with an empty value"\); continue\n/                  if not val:\n                      continue\n/'
mutate "C1  any cosign binary is accepted"       's/\[ "\$got" = "\$want" \] \|\|/true ||/'
mutate "R1  the repository is never passed to cosign" 's/                  pin = \["--certificate-identity", ident, "--certificate-oidc-issuer", i\["issuer"\]\] \+ src\n/                  pin = ["--certificate-identity", ident, "--certificate-oidc-issuer", i["issuer"]]\n/'
mutate "R2  the attestation is not held to the repository" 's/run\(\["verify-attestation", "--type", "cyclonedx"\] \+ LAYOUT \+ pin \+ \[ref\]\)/run(["verify-attestation", "--type", "cyclonedx"] + LAYOUT + pin[:4] + [ref])/'
mutate "R3  an unset repository passes silently" 's/                  print\(f"::warning title=verify-signatures::\{where\}: \{repo\} has no/                  pass  # print(f"::warning title=verify-signatures::{where}: {repo} has no/'
mutate "R4  the repository shape is not checked" 's/if not isinstance\(r_, str\) or not GH_REPOSITORY\.fullmatch\(r_\):/if not isinstance(r_, str):/'
mutate "R5  a repository under any issuer"         's/                  elif s\.get\("issuer"\) != GITHUB_ISSUER:/                  elif False:/'

ran=$((killed + survived + defects))
printf '\nran %s, killed %s, survived %s, harness defects %s\n' "$ran" "$killed" "$survived" "$defects"
[ "$ran" -eq "$EXPECTED" ] && [ "$survived" -eq 0 ] && [ "$defects" -eq 0 ]
