#!/usr/bin/env bash
# tests/mutate-base-verify.sh: each check in docker-release's base_verify steps is load-bearing. Every mutant
# runs on a pristine copy of the workflow, must change it (a no-op is a harness defect, not a kill), must
# still parse as YAML, and must make tests/base-verify.sh FAIL. Needs perl and python3 with PyYAML.
# shellcheck disable=SC2016  # each single-quoted string is a perl program; its $ belong to the workflow
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wf="$here/../.github/workflows/docker-release.yml"
EXPECTED=54
killed=0 survived=0 defects=0
tmp="$(mktemp -d "${TMPDIR:-/tmp}/bvermut.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

mutate() { # mutate <name> <perl -0 program>
  local m="$tmp/m.yml"
  cp "$wf" "$m"
  perl -0pi -e "$2" "$m"
  if cmp -s "$wf" "$m"; then printf '⚠️  NO-OP     %s\n' "$1"; defects=$((defects + 1)); return; fi
  if ! python3 -c 'import sys,yaml;yaml.safe_load(open(sys.argv[1]))' "$m" 2>/dev/null; then
    printf '⚠️  INVALID   %s\n' "$1"; defects=$((defects + 1)); return
  fi
  if bash "$here/base-verify.sh" "$m" > "$tmp/out" 2>&1; then
    printf '🔴 SURVIVED  %s\n' "$1"; survived=$((survived + 1))
  else
    printf '✅ killed    %s\n' "$1"; grep -E '^❌ FAIL' "$tmp/out" | head -2 | sed 's/^/              /'
    killed=$((killed + 1))
  fi
}

# The policy
mutate "B1  the identity is passed as an exact identity"   's/"--certificate-identity-regexp", ident,/"--certificate-identity", ident,/'
mutate "B2  the identity pattern loses its end anchor"      's/(IDENTITY_REGEXP: .*?\[0-9\]\+)\$\n/$1\n/'
mutate "B3  the identity pattern loses its start anchor"    's/IDENTITY_REGEXP: \^https/IDENTITY_REGEXP: https/'
mutate "B4  a dot in the identity is unescaped"             's/docker-release\\\.yml\@refs/docker-release.yml\@refs/'
mutate "B5  the identity allows any ref"                    's/\@refs\/tags\/v\[0-9\]\+\\\.\[0-9\]\+\\\.\[0-9\]\+\$/\@refs\/.*\$/'
mutate "B6  another issuer"                                 's/ISSUER: https:\/\/token\.actions\.githubusercontent\.com/ISSUER: https:\/\/accounts.google.com/'
mutate "B7  the issuer is not passed"                       's/"--certificate-oidc-issuer", issuer,//'
mutate "B8  the repository is not passed"                   's/\n\s*"--certificate-github-workflow-repository", repo, ref\]/ ref]/'
mutate "B9  one repository for every image"                 's/"--certificate-github-workflow-repository", repo, ref\]/"--certificate-github-workflow-repository", "sbe-devops\/csi-golang", ref]/'
mutate "B10 a fourth namespace in the map"                  's/"csi-python": "sbe-devops\/csi-python"\}/"csi-python": "sbe-devops\/csi-python", "csi-node": "sbe-devops\/csi-node"}/'
mutate "B11 the layout is left to cosign's default"         's/          LAYOUT = \["--new-bundle-format=false", "--experimental-oci11=false"\]/          LAYOUT = []/'
# The parse
mutate "P1  an unpinned base is not refused"                's/if not at or not DIGEST\.fullmatch\(digest\):/if False:/'
mutate "P2  the namespace anywhere in the path"             's/ns = parts\[-2\] if len\(parts\) >= 2 else ""/ns = next((x for x in parts if x in repos), "")/'
mutate "P3  build_args are ignored"                         's/val = bargs\.get\(name, scope\[name\]\)/val = scope[name]/'
mutate "P4  an ARG after the first FROM counts as global"   's/if word == "ARG" and not froms:/if word == "ARG":/'
mutate "P5  an ARG with no value passes as empty"           's/                  if not val:\n                      raise ValueError/                  if False:\n                      raise ValueError/'
mutate "P6  heredoc bodies are parsed as instructions"      's/for strip_tabs, delim in heredocs\(word, rest, f"\{path\}:\{start\}"\):/for strip_tabs, delim in []:/'
mutate "P7  comment lines inside a continuation are kept"   's/if buf and \(not raw\.strip\(\) or re\.match\(r"\\s\*#", raw\)\):/if False:/'
mutate "P8  stage names are not recorded"                   's/stages\.append\(toks\[2\]\.lower\(\) if len\(toks\) == 3 else f"#\{froms - 1\}"\)/stages.append("#")/'
mutate "P9  COPY --from a non-stage is skipped"             's/(can.t tell a stage from an image"\); return\n)              base\(ref, where\)/$1              return/'
mutate "P10 COPY --from is never checked"                   's/if flag == "--from":\n(\s*)other\(val, where\)/if flag == "--from":\n$1pass/'
mutate "P11 RUN --mount from= is never checked"             's/if k\.strip\(\)\.lower\(\) == "from":\n(\s*)other\(v, where\)/if k.strip().lower() == "from":\n$1pass/'
# PROOF's 🔁 on 437d8f3: read only what BuildKit reads the same way, refuse the rest
mutate "H1  a heredoc on any instruction"                   's/if m and word in \("RUN", "COPY", "ADD"\):/if m:/'
mutate "H2  a << inside quotes or mid-word is ignored"      's/if "<<" in left or \(found and QUOTING\.search\(left\)\):/if found and QUOTING.search(left):/'
mutate "H3  quoting beside a heredoc word is allowed"       's/if "<<" in left or \(found and QUOTING\.search\(left\)\):/if "<<" in left:/'
mutate "K1  --mount keys compared case-sensitively"         's/if k\.strip\(\)\.lower\(\) == "from":/if k.strip() == "from":/'
mutate "K2  flag names compared case-sensitively"           's/                      flag = flag\.lower\(\)\n/                      flag = flag\n/'
mutate "K3  a quoted --from or --mount is read anyway"      's/if not eq or not val or QUOTING\.search\(val\):/if not eq or not val:/'
mutate "K4  a valueless --from or --mount is read anyway"   's/if not eq or not val or QUOTING\.search\(val\):/if QUOTING.search(val):/'
mutate "D1  a ref may start with a dash"                    's/if not re\.match\(r"\[A-Za-z0-9\]", ref\):/if False:/'
mutate "P12 # syntax= is allowed"                           's/              if key == "syntax":\n/              if False:\n/'
mutate "P13 BUILDKIT_SYNTAX is allowed"                     's/if "BUILDKIT_SYNTAX" in bargs:/if False:/'
mutate "P14 no FROM at all passes"                          's/if not froms:\n/if False:\n/'
mutate "P15 problems don't fail the job"                    's/              if errors:\n/              if False:\n/'
# PROOF's 🔁 on 61afe44: the instruction word, and ORCA's boundary (each boundary mutant changes all three copies)
mutate "T1  the instruction word ends at a space again"      's/word, rest = re\.match\(r"\(\\S\+\)\\s\*\(\.\*\)", text, re\.S\)\.groups\(\)/word, _, rest = text.partition(" ")/'
mutate "T2  a word that isn't an instruction is skipped"     's/if word not in INSTRUCTIONS:/if False:/'
mutate "V1  the walker hands the boundary nothing"           's/verified\(\{ref\.rpartition\("\@"\)\[2\] for ref in images\}\)/verified(set())/'
mutate "BD1 an unverified image is allowed"                  's/elif got not in verified:/elif False:/g'
mutate "BD2 no provenance passes"                            's/if not isinstance\(prov, dict\) or not prov:/if False:/g'
mutate "BD3 an unknown provenance shape passes as empty"     's/fail\(f"the build.s provenance has a shape/deps = []; print(f"the build provenance has a shape/g'
mutate "BD4 materials that aren't a list are read anyway"   's/if not isinstance\(deps, list\) or not all\(isinstance\(d, dict\) for d in deps\):/if False:/g'
mutate "BD5 a malformed verified set is used anyway"         's/if not all\(DIGEST\.fullmatch\(d\) for d in verified\):/if False:/g'
mutate "BD6 unverified images don't fail the job"           's/          if bad:\n              fail\(/          if False:\n              fail(/g'
mutate "WB1 the push job's boundary never runs"              's/(      - name: Every image the push build pulled was verified \(base_verify\)\n        if: )inputs\.base_verify\n(        env:\n          METADATA: \$\{\{ steps\.push\.outputs\.metadata \}\}\n          VERIFIED: \$\{\{ needs\.build)/$1false\n$2/'
mutate "WB2 the test-build boundary reads another build"     's/(test build pulled was verified \(base_verify\)\n        if: inputs\.base_verify\n        env:\n          METADATA: \$\{\{ steps\.)build(\.outputs\.metadata)/$1push$2/'
# PROOF's reverse check and the required set (follow-up to #39)
mutate "RV1 the reverse check never fails"                   's/for d in sorted\(required - pulled\):/for d in []:/g'
mutate "RV2 a required digest need not be verified"          's/if not required <= verified:/if False:/g'
mutate "RQ1 required = every verified base (no reachability)" 's/required = set\(\)\.union\(\*\(stage_imgs\[i\] for i in reach\)\) if reach else set\(\)/required = set().union(*stage_imgs) if stage_imgs else set()/'
mutate "RQ2 stage edges are not recorded"                     's/                  stage_deps\[froms - 1\]\.add\(i\)/                  pass/'
mutate "RQ3 the walker hands the boundary no required set"   's/o\.write\("required=" \+ " "\.join\(sorted\(required & set\(digests\)\)\) \+ "\\n"\)/o.write("required=\\n")/'
mutate "WB3 the push job's boundary gets no required set"    's/          REQUIRED: \$\{\{ needs\.build\.outputs\.base_required \}\}\n//'
# The binary and the wiring
mutate "C1  any cosign binary is accepted"                  's/\[ "\$got" = "\$want" \] \|\| \{ echo "::error::cosign hashes to \$got, not v3\.1\.4.s \$want"; exit 1; \}\n(\s*cosign version 2>&1 \| grep -E .\^GitVersion:. \|\| true\n\n\s*# The policy is CONSTANT)/true\n$1/'
mutate "W1  the check runs before the primary ECR login"    's/(      - name: Login to ECR\n        uses: aws-actions\/amazon-ecr-login\@[0-9a-f]{40} # v[0-9.]+\n\n)(.*?)(      - name: Build \(load for testing\)\n)/$2$1$3/s'
mutate "W2  the build runs before the check"                's/(      # ── base_verify: .*?)(      - name: Build \(load for testing\)\n.*?)(      - name: The tested manifest\n)/$2$1$3/s'

ran=$((killed + survived + defects))
printf '\nran %s, killed %s, survived %s, harness defects %s\n' "$ran" "$killed" "$survived" "$defects"
[ "$ran" -eq "$EXPECTED" ] && [ "$survived" -eq 0 ] && [ "$defects" -eq 0 ]
