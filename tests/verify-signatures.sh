#!/usr/bin/env bash
# tests/verify-signatures.sh [workflow]: verify-signatures.yml's own step bytes against fixture manifests and a
# stub cosign, one case per failure mode against a passing control (FB's list, CE-2026-11-29-12).
#
# The stub cosign answers from a "signature database" (kind ref identity issuer [source-repo] per line; the
# source repo is the certificate's GitHub Workflow Repository, "-" or absent when unknown) and REFUSES any
# call that isn't pinned exactly: no --certificate-identity-regexp, an identity and an issuer always given,
# and --type cyclonedx on every attestation check. So "the right flags" is asserted on every call, and a
# pass means a db line matched exactly.
#
# Runs on bash 3.2 (macOS) and later; needs python3 with PyYAML (to read the steps out of the workflow).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wf="${1:-$here/../.github/workflows/verify-signatures.yml}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/vsig.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok()  { printf '✅ %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '❌ FAIL  %s\n        %s\n' "$1" "$2"; fail=$((fail + 1)); }

# step <name>: that step's run: body, exactly as shipped.
step() { python3 -c 'import sys,yaml
w=yaml.safe_load(open(sys.argv[1]))
for s in w["jobs"]["verify"]["steps"]:
    if s.get("name")==sys.argv[2]: print(s["run"]); break
else: sys.exit("no step "+sys.argv[2])' "$wf" "$1"; }
FIND="$(step 'Find the images (digest-pinned, mapped, not banned)')" || exit 2
VERIFY="$(step 'Verify every image (signature + CycloneDX attestation, exact identity)')" || exit 2
CHECKSUM="$(step 'cosign is v3.1.4, by checksum')" || exit 2

# ── the stub cosign ──
mkdir -p "$tmp/bin"
cat > "$tmp/bin/cosign" <<'STUB'
#!/usr/bin/env bash
echo "cosign $*" >> "$COSIGN_LOG"
kind="$1"; shift
case "$kind" in verify) k=sig ;; verify-attestation) k=att ;; version) echo "GitVersion: stub"; exit 0 ;; *) echo "stub: unexpected $kind" >&2; exit 9 ;; esac
id="" iss="" typ="" ref="" legacy="" nooci11="" src=""
while [ $# -gt 0 ]; do
  case "$1" in
    *regexp*) echo "stub: a regexp flag ($1) is never allowed" >&2; exit 8 ;;
    --certificate-identity) id="$2"; shift ;;
    --certificate-oidc-issuer) iss="$2"; shift ;;
    --certificate-github-workflow-repository) [ -n "$2" ] || { echo "stub: an empty repository" >&2; exit 8; }; src="$2"; shift ;;
    --type) typ="$2"; shift ;;
    --new-bundle-format=false) legacy=1 ;;
    --experimental-oci11=false) nooci11=1 ;;
    -*) echo "stub: unexpected flag $1" >&2; exit 9 ;;
    *) ref="$1" ;;
  esac
  shift
done
[ -n "$id" ] && [ -n "$iss" ] || { echo "stub: identity and issuer are required" >&2; exit 8; }
# SBE's signatures are cosign v2's legacy tag layout: the gate must ask for it explicitly, never by default.
[ -n "$legacy" ] && [ -n "$nooci11" ] || { echo "stub: the legacy layout must be set explicitly (--new-bundle-format=false --experimental-oci11=false)" >&2; exit 8; }
[ "$k" = sig ] || [ "$typ" = cyclonedx ] || { echo "stub: attestation without --type cyclonedx" >&2; exit 8; }
# cosign compares the repository only when asked (pkg/cosign/verify.go validateCertExtensions @ v3.1.4).
while read -r a b c d e; do
  [ "$a $b $c $d" = "$k $ref $id $iss" ] || continue
  [ -z "$src" ] || [ "$src" = "${e:--}" ] && exit 0
done < "$SIGDB"
echo "Error: no matching signatures" >&2; exit 1
STUB
chmod +x "$tmp/bin/cosign"

R1=112401921630.dkr.ecr.us-east-1.amazonaws.com/csi-golang/golang1-26
R2=215671569217.dkr.ecr.us-east-1.amazonaws.com/mcp-gateway
D1=sha256:$(printf '1%.0s' $(seq 64))
D2=sha256:$(printf '2%.0s' $(seq 64))
D3=sha256:$(printf '3%.0s' $(seq 64))
ISS=https://token.actions.githubusercontent.com
ID_REL=https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/tags/v0.13.2
ID_PRO=https://github.com/sbe-devops/container-workflows/.github/workflows/docker-promote.yml@refs/tags/v0.13.2
# The certificates' source repositories: the CALLERS of the shared workflow, which the identity doesn't name.
SRC1=sbe-devops/csi-golang
SRC2=sbe-devops/mcp-gateway

# fixture <dir>: a caller repo with a signer map and two rendered manifests (the control).
fixture() {
  rm -rf "$1"; mkdir -p "$1/rendered/app" "$1/.sbe"
  cat > "$1/.sbe/signers.json" <<EOF
{
  "$R1": {"issuer": "$ISS", "identities": ["$ID_REL"]},
  "$R2": {"issuer": "$ISS", "identities": ["$ID_REL", "$ID_PRO"]}
}
EOF
  cat > "$1/rendered/app/deploy.yaml" <<EOF
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      initContainers:
        - name: init
          image: "$R1@$D1"
      containers:
        - name: gw
          image: $R2:v0.1.1@$D2
          imagePullPolicy: IfNotPresent
EOF
  printf '%s\n' '{"kind":"ConfigMap","data":{"note":"no images here"}}' > "$1/rendered/app/cm.json"
  # The control's db: R1 signed+attested by release; R2 by PROMOTE only (the second listed identity).
  printf '%s\n' "sig $R1@$D1 $ID_REL $ISS $SRC1" "att $R1@$D1 $ID_REL $ISS $SRC1" \
                "sig $R2@$D2 $ID_PRO $ISS $SRC2" "att $R2@$D2 $ID_PRO $ISS $SRC2" > "$tmp/sigdb"
}

# run_gate <repo dir> [banned]: the find step, then (if it passed) the verify step. rc → $?; output → $tmp/out
run_gate() {
  : > "$tmp/out"; : > "$tmp/gh_out"; : > "$tmp/cosign.log"
  ( cd "$1" && env RUNNER_TEMP="$tmp" GITHUB_OUTPUT="$tmp/gh_out" SIGNER_MAP=".sbe/signers.json" \
      SCAN_PATHS="${PATHS:-rendered/**/*.yaml
rendered/**/*.json}" BANNED="${2:-}" bash -euo pipefail -c "$FIND" ) >> "$tmp/out" 2>&1 || return 1
  ( cd "$1" && env PATH="$tmp/bin:$PATH" RUNNER_TEMP="$tmp" GITHUB_OUTPUT="$tmp/gh_out" COSIGN_LOG="$tmp/cosign.log" \
      SIGDB="$tmp/sigdb" bash -euo pipefail -c "$VERIFY" ) >> "$tmp/out" 2>&1
}
# expect_fail <name> <reason substring>  (after a fixture change)
expect_fail() {
  if run_gate "$tmp/repo" "${BAN:-}"; then bad "$1" "PASSED: $(cat "$tmp/out")"; return; fi
  if grep -q '^verified=true$' "$tmp/gh_out"; then bad "$1" "failed, but verified=true was written"; return; fi
  if grep -qF -- "$2" "$tmp/out"; then ok "$1 (refused: $2)"; else bad "$1" "failed, but not for '$2': $(cat "$tmp/out")"; fi
}

echo "── the passing control ──────────────────────────────────────────────────────────"
fixture "$tmp/repo"
if run_gate "$tmp/repo"; then
  if grep -qx 'verified=true' "$tmp/gh_out" \
     && grep -qxF "images=[\"$R1@$D1\", \"$R2@$D2\"]" "$tmp/gh_out" \
     && grep -qx 'registries=112401921630,215671569217' "$tmp/gh_out"; then
    ok "control: 2 images (one tag@digest), both verify, verified=true, both registries listed"
  else bad "control outputs" "$(cat "$tmp/gh_out")"; fi
else bad "control" "$(cat "$tmp/out")"; fi
if grep -qF "verified $R2@$D2 (signed and attested by $ID_PRO)" "$tmp/out"; then
  ok "control: an image passes on its SECOND listed identity"; else bad "second identity" "$(cat "$tmp/out")"; fi
if grep -q -- '-regexp' "$tmp/cosign.log"; then bad "no call uses -regexp" "$(cat "$tmp/cosign.log")"
else ok "no cosign call uses a -regexp flag ($(wc -l < "$tmp/cosign.log" | tr -d ' ') calls, all pinned exactly)"; fi
if grep -qF "cosign verify-attestation --type cyclonedx --new-bundle-format=false --experimental-oci11=false --certificate-identity $ID_REL --certificate-oidc-issuer $ISS $R1@$D1" "$tmp/cosign.log"; then
  ok "the attestation check is cyclonedx, by the same identity and issuer"; else bad "attestation call" "$(cat "$tmp/cosign.log")"; fi

# The issuer is the MAPPED one, not an assumed GitHub default: a map naming another issuer must pass on it.
fixture "$tmp/repo"; python3 -I -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m[sys.argv[2]]["issuer"]="https://accounts.example.com";json.dump(m,open(p,"w"))' "$tmp/repo/.sbe/signers.json" "$R1"
printf '%s\n' "sig $R1@$D1 $ID_REL https://accounts.example.com" "att $R1@$D1 $ID_REL https://accounts.example.com" "sig $R2@$D2 $ID_PRO $ISS" "att $R2@$D2 $ID_PRO $ISS" > "$tmp/sigdb"
if run_gate "$tmp/repo" && grep -qx 'verified=true' "$tmp/gh_out"; then
  ok "the issuer passed is the map's (a non-GitHub issuer verifies on its own)"
else bad "the map's issuer" "$(cat "$tmp/out")"; fi

echo "── the source repository (--certificate-github-workflow-repository) ──────────────"
# set_src <image repo> <json value>: put "repository" on that signer-map entry.
set_src() { python3 -I -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m[sys.argv[2]]["repository"]=json.loads(sys.argv[3]);json.dump(m,open(p,"w"))' "$tmp/repo/.sbe/signers.json" "$1" "$2"; }
WARN_TAIL='has no "repository" in the signer map, so its source repository is NOT checked: any repository calling the mapped workflow at that ref could have signed it'

# Unset: verifies exactly as before, and warns once per image, naming it.
fixture "$tmp/repo"
if run_gate "$tmp/repo" && grep -qx 'verified=true' "$tmp/gh_out" \
   && grep -qF "::warning title=verify-signatures::rendered/app/deploy.yaml:8: $R1 $WARN_TAIL" "$tmp/out" \
   && grep -qF "::warning title=verify-signatures::rendered/app/deploy.yaml:11: $R2 $WARN_TAIL" "$tmp/out" \
   && [ "$(grep -c '^::warning' "$tmp/out")" -eq 2 ] && ! grep -q -- '--certificate-github-workflow-repository' "$tmp/cosign.log"; then
  ok "unset: verifies as before (no repository flag sent) and warns once per image, naming it"
else bad "unset repository warns" "$(cat "$tmp/out")"; fi

# Set and right: passes, sends the flag on BOTH the signature and the attestation check, and doesn't warn for it.
fixture "$tmp/repo"; set_src "$R2" "\"$SRC2\""
if run_gate "$tmp/repo" && grep -qx 'verified=true' "$tmp/gh_out" \
   && grep -qxF "cosign verify --new-bundle-format=false --experimental-oci11=false --certificate-identity $ID_PRO --certificate-oidc-issuer $ISS --certificate-github-workflow-repository $SRC2 $R2@$D2" "$tmp/cosign.log" \
   && grep -qxF "cosign verify-attestation --type cyclonedx --new-bundle-format=false --experimental-oci11=false --certificate-identity $ID_PRO --certificate-oidc-issuer $ISS --certificate-github-workflow-repository $SRC2 $R2@$D2" "$tmp/cosign.log" \
   && grep -qF "verified $R2@$D2 (signed and attested by $ID_PRO, built from $SRC2)" "$tmp/out" \
   && ! grep -qF "$R2 $WARN_TAIL" "$tmp/out" && grep -qF "$R1 $WARN_TAIL" "$tmp/out"; then
  ok "right repository: verifies; the flag is on the signature AND the attestation check; only the unset image warns"
else bad "right repository" "$(cat "$tmp/out"; cat "$tmp/cosign.log")"; fi

# THE FINDING (fitbooks-io/mcp#20): the same shared-workflow identity, but built in ANOTHER repository.
fixture "$tmp/repo"; set_src "$R2" "\"$SRC2\""
printf '%s\n' "sig $R1@$D1 $ID_REL $ISS $SRC1" "att $R1@$D1 $ID_REL $ISS $SRC1" \
              "sig $R2@$D2 $ID_PRO $ISS sbe-devops/other" "att $R2@$D2 $ID_PRO $ISS sbe-devops/other" > "$tmp/sigdb"
expect_fail "wrong repository: the right identity, built from another repository" "signature by $ID_PRO: Error: no matching signatures"
# ...and the attestation's own certificate is held to it too.
fixture "$tmp/repo"; set_src "$R2" "\"$SRC2\""
printf '%s\n' "sig $R1@$D1 $ID_REL $ISS $SRC1" "att $R1@$D1 $ID_REL $ISS $SRC1" \
              "sig $R2@$D2 $ID_PRO $ISS $SRC2" "att $R2@$D2 $ID_PRO $ISS sbe-devops/other" > "$tmp/sigdb"
expect_fail "wrong repository on the attestation only" "cyclonedx attestation by $ID_PRO"
# A prefix is not a match (PROOF on #36): built in `<repo>-evil`, pinned to `<repo>`. The stub compares
# exactly, as cosign does; test.yml sign-arm64 measures the real compare.
fixture "$tmp/repo"; set_src "$R2" "\"$SRC2\""
printf '%s\n' "sig $R1@$D1 $ID_REL $ISS $SRC1" "att $R1@$D1 $ID_REL $ISS $SRC1" \
              "sig $R2@$D2 $ID_PRO $ISS $SRC2-evil" "att $R2@$D2 $ID_PRO $ISS $SRC2-evil" > "$tmp/sigdb"
expect_fail "a prefix-extended repository: built in $SRC2-evil, pinned to $SRC2" "signature by $ID_PRO: Error: no matching signatures"

fixture "$tmp/repo"; set_src "$R2" '"https://github.com/sbe-devops/mcp-gateway"'
expect_fail "a repository given as a URL" "repository must be <owner>/<repo>"
fixture "$tmp/repo"; set_src "$R2" '"mcp-gateway"'
expect_fail "a repository with no owner" "repository must be <owner>/<repo>"
fixture "$tmp/repo"; set_src "$R2" '""'
expect_fail "an empty repository (never read as unset)" "repository must be <owner>/<repo>"
fixture "$tmp/repo"; set_src "$R2" '["sbe-devops/mcp-gateway"]'
expect_fail "a repository that isn't a string" "repository must be <owner>/<repo>"
fixture "$tmp/repo"; python3 -I -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m[sys.argv[2]]["issuer"]="https://accounts.example.com";json.dump(m,open(p,"w"))' "$tmp/repo/.sbe/signers.json" "$R1"; set_src "$R1" "\"$SRC1\""
expect_fail "a repository under a non-GitHub issuer" "repository is a GitHub Actions certificate field"

echo "── each failure mode ────────────────────────────────────────────────────────────"
fixture "$tmp/repo"; python3 -I -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m.pop(sys.argv[2]);json.dump(m,open(p,"w"))' "$tmp/repo/.sbe/signers.json" "$R2"
expect_fail "unmapped: an image whose repository is not in the signer map" "$R2 is not in the signer map"

fixture "$tmp/repo"; grep -v "$R1@$D1" "$tmp/sigdb" > "$tmp/x" && mv "$tmp/x" "$tmp/sigdb"
expect_fail "unsigned: no signature at all" "$R1@$D1 does not verify"

fixture "$tmp/repo"; printf '%s\n' "sig $R1@$D1 https://github.com/someone/else/.github/workflows/x.yml@refs/heads/main $ISS" "att $R1@$D1 https://github.com/someone/else/.github/workflows/x.yml@refs/heads/main $ISS" "sig $R2@$D2 $ID_PRO $ISS" "att $R2@$D2 $ID_PRO $ISS" > "$tmp/sigdb"
expect_fail "wrong identity: signed, but by someone else" "$R1@$D1 does not verify"

fixture "$tmp/repo"; printf '%s\n' "sig $R1@$D1 $ID_REL https://accounts.example.com" "att $R1@$D1 $ID_REL https://accounts.example.com" "sig $R2@$D2 $ID_PRO $ISS" "att $R2@$D2 $ID_PRO $ISS" > "$tmp/sigdb"
expect_fail "wrong issuer: the right identity from another OIDC issuer" "$R1@$D1 does not verify"

fixture "$tmp/repo"; BAN="$D2" expect_fail "banned: a banned digest, however well signed" "$R2@$D2 is BANNED"

fixture "$tmp/repo"; grep -v "^att $R2@$D2" "$tmp/sigdb" > "$tmp/x" && mv "$tmp/x" "$tmp/sigdb"
expect_fail "missing attestation: signed, but no CycloneDX attestation" "cyclonedx attestation by $ID_PRO"

fixture "$tmp/repo"; printf 'kind: ConfigMap\n' > "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "zero digests: manifests with no image at all" "no digest-pinned image found"

fixture "$tmp/repo"; printf '%s\n' "      containers:" "        - name: x" "          image: $R1:v26.11.2" >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "tag, not digest: an image: by tag only" "image '$R1:v26.11.2' is not pinned by digest"

fixture "$tmp/repo"; printf '%s\n' "      containers:" "        - image: nginx" >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "a bare short name (no registry, no digest)" "image 'nginx' is not pinned by digest"

# PROOF r1 on #31: the image key in any style, anywhere on a line, or with its value on the next line.
fixture "$tmp/repo"; printf '%s\n' '        initContainers: [{name: x, image: "nginx:1.27"}]' >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "flow YAML: [{name: x, image: \"nginx:1.27\"}]" "image 'nginx:1.27' is not pinned by digest"
fixture "$tmp/repo"; printf '%s\n' '{"kind":"Pod","spec":{"containers":[{"name":"x","image":"nginx:1.27"}]}}' > "$tmp/repo/rendered/app/pod.json"
expect_fail "compact JSON: {\"image\":\"nginx:1.27\"}" "rendered/app/pod.json:1: image 'nginx:1.27' is not pinned by digest"
fixture "$tmp/repo"; printf '%s\n' "        - name: y" "          image:" "            nginx:1.27" >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "the value on the NEXT line" "image 'nginx:1.27' is not pinned by digest"
fixture "$tmp/repo"; printf '%s\n' "        - name: y" '          image: ""' >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "an empty quoted value" "an image key with an empty value"
fixture "$tmp/repo"; printf '%s' "        - name: y
          image:" >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "an image key with nothing after it (end of file)" "an image key with an empty value"
fixture "$tmp/repo"; printf '%s\n' "        - name: y" "          image: *base" >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "a YAML alias as the value (unreadable, so refused)" "image '*base' is not pinned by digest"
# ...and the scan does not over-reach: these keys are not 'image'.
fixture "$tmp/repo"; printf '%s\n' "          imagePullPolicy: Always" "          baseimage: nginx" "          image_tag: v1" >> "$tmp/repo/rendered/app/deploy.yaml"
if run_gate "$tmp/repo" && grep -qx 'verified=true' "$tmp/gh_out"; then
  ok "imagePullPolicy / baseimage / image_tag are not the image key (the control still passes)"
else bad "near-miss keys" "$(cat "$tmp/out")"; fi
# A digest-pinned image in flow style is FOUND (not just tolerated): an unsigned one fails.
fixture "$tmp/repo"; printf '%s\n' "        sidecars: [{name: s, image: \"$R1@$D3\"}]" >> "$tmp/repo/rendered/app/deploy.yaml"
expect_fail "a digest image in flow style is collected and verified" "$R1@$D3 does not verify"

echo "── inputs that are refused before anything runs ─────────────────────────────────"
fixture "$tmp/repo"; PATHS="rendered/missing/*.yaml" expect_fail "a paths entry that matches no file" "matches no file"
fixture "$tmp/repo"; PATHS="../outside/*.yaml" expect_fail "a path leaving the repository" "must be relative and inside the repository"
fixture "$tmp/repo"; BAN="sha256:nothex" expect_fail "a malformed banned digest" "is not sha256:<64 hex>"
fixture "$tmp/repo"; printf '{"%s:latest": {"issuer": "%s", "identities": ["%s"]}}' "$R1" "$ISS" "$ID_REL" > "$tmp/repo/.sbe/signers.json"
expect_fail "a signer-map key with a tag" "is not <registry>/<repository>"
fixture "$tmp/repo"; printf '{"%s": {"issuer": "%s", "identities": []}}' "$R1" "$ISS" > "$tmp/repo/.sbe/signers.json"
expect_fail "a signer-map entry with no identities" "identities must be a non-empty list"
fixture "$tmp/repo"; printf '{"%s": {"issuer": "%s", "identity_regexp": ".*"}}' "$R1" "$ISS" > "$tmp/repo/.sbe/signers.json"
expect_fail "a signer-map entry with a regexp field" "must be exactly {issuer, identities}"
# An EXTRA key next to valid ones is refused too, never ignored: a regexp or a misspelt "repositroy" would
# otherwise read as a binding that isn't there.
fixture "$tmp/repo"; printf '{"%s": {"issuer": "%s", "identities": ["%s"], "identity_regexp": ".*"}}' "$R1" "$ISS" "$ID_REL" > "$tmp/repo/.sbe/signers.json"
expect_fail "a signer-map entry with an extra regexp field beside its identities" "must be exactly {issuer, identities} plus an optional repository"
fixture "$tmp/repo"; printf '{"%s": {"issuer": "%s", "identities": ["%s"], "repositroy": "%s"}}' "$R1" "$ISS" "$ID_REL" "$SRC1" > "$tmp/repo/.sbe/signers.json"
expect_fail "a misspelt repository key" "must be exactly {issuer, identities} plus an optional repository"

fixture "$tmp/repo"; python3 -I -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m[sys.argv[2]]["identities"]=["github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@v0.13.2"];json.dump(m,open(p,"w"))' "$tmp/repo/.sbe/signers.json" "$R1"
expect_fail "a GitHub identity with no https:// and no refs/tags/ (TOOLING)" "is not https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@refs/(tags|heads)/<ref>"
fixture "$tmp/repo"; python3 -I -c 'import json,sys;p=sys.argv[1];m=json.load(open(p));m[sys.argv[2]]["identities"]=["https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml"];json.dump(m,open(p,"w"))' "$tmp/repo/.sbe/signers.json" "$R1"
expect_fail "a GitHub identity with no @ref at all" "is not https://github.com/<owner>/<repo>/.github/workflows/"

echo "── every failure is reported, not just the first ────────────────────────────────"
fixture "$tmp/repo"; printf '%s\n' "          image: $R1@$D3" >> "$tmp/repo/rendered/app/deploy.yaml"
: > "$tmp/sigdb"
if run_gate "$tmp/repo"; then bad "3 unsigned images" "passed"
elif grep -qF "3 of 3 image(s) failed verification" "$tmp/out" && [ "$(grep -c 'does not verify' "$tmp/out")" -eq 3 ]; then
  ok "three unsigned images: all three named, then '3 of 3 failed'"
else bad "3 unsigned images" "$(cat "$tmp/out")"; fi

echo "── the cosign checksum pin ──────────────────────────────────────────────────────"
if env PATH="$tmp/bin:$PATH" bash -euo pipefail -c "$CHECKSUM" > "$tmp/out" 2>&1; then
  bad "a cosign that isn't v3.1.4's bytes is refused" "the stub passed the checksum"
elif grep -qF "not v3.1.4's" "$tmp/out"; then ok "a cosign that isn't v3.1.4's bytes is refused"
else bad "checksum" "$(cat "$tmp/out")"; fi

echo "── the workflow's shape ─────────────────────────────────────────────────────────"
perms="$(python3 -c 'import sys,yaml;w=yaml.safe_load(open(sys.argv[1]));print(sorted(w["jobs"]["verify"]["permissions"].items()), w["permissions"])' "$wf")"
if [ "$perms" = "[('contents', 'read'), ('id-token', 'write')] {'contents': 'read'}" ]; then
  ok "permissions: the job has id-token: write + contents: read only; the workflow default is contents: read"
else bad "permissions" "$perms"; fi
cond="$(python3 -c 'import sys,yaml;w=yaml.safe_load(open(sys.argv[1]));print([s.get("name") for s in w["jobs"]["verify"]["steps"] if "if" in s], "if" in w["jobs"]["verify"])' "$wf")"
if [ "$cond" = "[\"Log in to the images' ECR registries\"] False" ]; then
  ok "nothing in the gate is conditional but the ECR login (the job itself has no if:)"
else bad "conditions" "$cond"; fi

printf '\nverify-signatures: %s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
