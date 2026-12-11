#!/usr/bin/env bash
# test.yml `base-verify-canary`: docker-release's base_verify step, its own bytes, against REAL cosign v3.1.4 and
# a REAL keyless signature (Fulcio + Rekor), in a local registry under a CSI-shaped path (…/csi-golang/…).
#
# What a stub can't show: that cosign itself accepts the step's flags (identity REGEXP + issuer + the GitHub
# Workflow Repository extension + the legacy layout) on a genuine certificate, and refuses each wrong one.
# The image here was signed by THIS workflow (test.yml), not docker-release, so the controls swap in this
# job's identity and repository for the shipped ones, one at a time:
#   1 this job's identity + this repository            → PASS (the control: real cosign, real flags)
#   2 same policy, an unsigned image                   → FAIL
#   3 the SHIPPED identity (docker-release@tag)         → FAIL: test.yml is not docker-release
#   4 the SHIPPED repository map (sbe-devops/csi-golang) → FAIL: built from container-workflows
#   5 another issuer                                    → FAIL
#   6 the shipped policy as-is                          → FAIL (both)
# NOT shown here: a real CSI base. No role trusts this repository's jobs to read SBE's ECR (sbe-csi-ci-pull needs
# repo csi-* AND a container-workflows TAG job_workflow_ref), so that is measured after the release, in a csi-*
# PR build with base_verify: true.
#
# env: REPO (registry/…/csi-golang/<image>), SIGNED, UNSIGNED (sha256 digests),
#      GITHUB_WORKFLOW_REF, GITHUB_REPOSITORY (set by the runner).
set -euo pipefail
for d in "$SIGNED" "$UNSIGNED"; do
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::not a digest: '$d'"; exit 1; }
done
[ -n "${GITHUB_WORKFLOW_REF:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ] || { echo "::error::GITHUB_WORKFLOW_REF/GITHUB_REPOSITORY unset"; exit 1; }
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wf="$here/../.github/workflows/docker-release.yml"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/bvcanary.XXXXXX")"

# The step's body and its shipped policy, read from the workflow.
python3 - "$wf" "$work" <<'PY'
import json, sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
s = [s for s in w["jobs"]["build"]["steps"] if s.get("name") == "Verify the base images (base_verify)"]
assert len(s) == 1, s
open(sys.argv[2] + "/verify.sh", "w").write(s[0]["run"])
json.dump({k: s[0]["env"][k] for k in ("IDENTITY_REGEXP", "ISSUER", "REPOSITORIES")}, open(sys.argv[2] + "/policy.json", "w"))
PY
pol() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$work/policy.json" "$1"; }
SHIP_IDENT="$(pol IDENTITY_REGEXP)"; SHIP_ISSUER="$(pol ISSUER)"; SHIP_REPOS="$(pol REPOSITORIES)"
OUR_IDENT="^$(python3 -c 'import re,sys; print(re.escape("https://github.com/" + sys.argv[1]))' "$GITHUB_WORKFLOW_REF")\$"
OUR_REPOS="$(python3 -c 'import json,sys; print(json.dumps({"csi-golang": sys.argv[1]}))' "$GITHUB_REPOSITORY")"
case "$REPO" in */csi-golang/*) ;; *) echo "::error::REPO must sit under a csi-golang/ namespace ('$REPO')"; exit 1 ;; esac

bad=0
check() { # check <want: pass|fail> <label> <image ref> <identity> <issuer> <repositories>
  printf 'FROM %s\n' "$3" > "$work/Dockerfile"
  if (cd "$work" && DOCKERFILE=Dockerfile BUILD_ARGS="" IDENTITY_REGEXP="$4" ISSUER="$5" REPOSITORIES="$6" bash "$work/verify.sh") > "$work/out" 2>&1
  then got=pass; else got=fail; fi
  if [ "$got" = "$1" ]; then echo "  ✅ $2: $got"; else echo "  🔴 $2: $got, want $1"; bad=$((bad + 1)); fi
  sed 's/^/       /' "$work/out" | cut -c1-400
}
echo "this job's identity: $OUR_IDENT"
check pass "1 this job's identity and repository (control)" "$REPO@$SIGNED"   "$OUR_IDENT"  "$SHIP_ISSUER" "$OUR_REPOS"
check fail "2 an unsigned image"                           "$REPO@$UNSIGNED" "$OUR_IDENT"  "$SHIP_ISSUER" "$OUR_REPOS"
check fail "3 the shipped identity (docker-release@tag)"   "$REPO@$SIGNED"   "$SHIP_IDENT" "$SHIP_ISSUER" "$OUR_REPOS"
check fail "4 the shipped repository map"                  "$REPO@$SIGNED"   "$OUR_IDENT"  "$SHIP_ISSUER" "$SHIP_REPOS"
check fail "5 another issuer"                              "$REPO@$SIGNED"   "$OUR_IDENT"  "https://accounts.google.com" "$OUR_REPOS"
check fail "6 the shipped policy, as shipped"              "$REPO@$SIGNED"   "$SHIP_IDENT" "$SHIP_ISSUER" "$SHIP_REPOS"
if [ "$bad" -ne 0 ]; then echo "🔴 $bad case(s) wrong"; exit 1; fi
echo "✅ real cosign: the step's flags verify a genuine signature, and refuse unsigned, another identity, another repository and another issuer"
