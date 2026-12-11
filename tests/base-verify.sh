#!/usr/bin/env bash
# tests/base-verify.sh [workflow]: docker-release's `base_verify` steps, their own bytes, against fixture
# Dockerfiles and a stub cosign: one case per failure mode, beside passing controls (CE-2026-12-11-01).
#
# The stub cosign answers from a "signature database", one line per signature: ref|SAN|issuer|repository
# (the certificate's identity, its OIDC issuer and its GitHub Workflow Repository extension). It REFUSES any
# call that isn't the exact shape the step must make: `verify`, the legacy layout set explicitly, an identity
# REGEXP (matched against the SAN the way cosign does, unanchored unless the pattern anchors itself), an
# exact issuer, and an exact repository, every time. So a pass means a db line matched under the real policy.
#
# Also the wiring, read from the workflow: the input is opt-in, every base_verify step is gated on it, the
# check sits after both registry logins and before the first build, and the policy is the literal constant.
#
# Runs on bash 3.2 (macOS) and later; needs python3 with PyYAML.
# shellcheck disable=SC2015  # `cond && ok … || bad …`: ok only prints and counts, it never fails
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wf="${1:-$here/../.github/workflows/docker-release.yml}"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/bver.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok()  { printf '✅ %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '❌ FAIL  %s\n        %s\n' "$1" "$2"; fail=$((fail + 1)); }

# step <field> <name>: that build-job step's run: body (or its env as KEY=VALUE lines), exactly as shipped.
step() { python3 -c 'import sys,yaml
w=yaml.safe_load(open(sys.argv[1]))
for s in w["jobs"]["build"]["steps"]:
    if s.get("name")==sys.argv[3]:
        if sys.argv[2]=="run": print(s["run"])
        else:
            for k,v in (s.get("env") or {}).items(): print(f"{k}={v}")
        break
else: sys.exit("no step "+sys.argv[3])' "$wf" "$1" "$2"; }
VNAME='Verify the base images (base_verify)'
VERIFY="$(step run "$VNAME")" || exit 2
CHECKSUM="$(step run 'cosign is v3.1.4, by checksum (base_verify)')" || exit 2
printf '%s\n' "$VERIFY" > "$tmp/verify.sh"
printf '%s\n' "$CHECKSUM" > "$tmp/checksum.sh"
# The policy, read from the step's env (so a mutated constant is what runs).
penv() { step env "$VNAME" | python3 -c 'import sys
for l in sys.stdin:
    k,_,v=l.rstrip("\n").partition("=")
    if k==sys.argv[1]: print(v)' "$1"; }
P_IDENT="$(penv IDENTITY_REGEXP)"; P_ISSUER="$(penv ISSUER)"; P_REPOS="$(penv REPOSITORIES)"

# ── the stub cosign ──
mkdir -p "$tmp/bin"
cat > "$tmp/bin/cosign" <<'STUB'
#!/usr/bin/env python3
import os, re, sys
a = sys.argv[1:]
open(os.environ["COSIGN_LOG"], "a").write("cosign " + " ".join(a) + "\n")
def no(m, rc=8):
    sys.stderr.write("stub: " + m + "\n"); sys.exit(rc)
if a[:1] == ["version"]:
    print("GitVersion: stub"); sys.exit(0)
if a[:1] != ["verify"]:
    no("unexpected " + " ".join(a[:1]), 9)
a = a[1:]
f, ref, i = {}, None, 0
while i < len(a):
    t = a[i]
    if t in ("--new-bundle-format=false", "--experimental-oci11=false"):
        f[t] = True
    elif t in ("--certificate-identity-regexp", "--certificate-oidc-issuer", "--certificate-github-workflow-repository"):
        if t in f: no("repeated " + t)
        f[t] = a[i + 1]; i += 1
    elif t.startswith("-"):
        no("unexpected flag " + t, 9)
    elif ref is None:
        ref = t
    else:
        no("two references", 9)
    i += 1
for need in ("--new-bundle-format=false", "--experimental-oci11=false"):
    if need not in f: no("the legacy layout must be set explicitly (" + need + ")")
for need in ("--certificate-identity-regexp", "--certificate-oidc-issuer", "--certificate-github-workflow-repository"):
    if not f.get(need): no(need + " is required and must be non-empty")
for line in open(os.environ["SIGDB"]):
    r, san, iss, repo = line.rstrip("\n").split("|")
    if r == ref and re.search(f["--certificate-identity-regexp"], san) and iss == f["--certificate-oidc-issuer"] \
            and repo == f["--certificate-github-workflow-repository"]:
        sys.exit(0)
no("no matching signatures: " + str(ref), 1)
STUB
chmod +x "$tmp/bin/cosign"

d() { printf 'sha256:%064d' "$1"; }   # a fixture digest
HOST=862231074226.dkr.ecr.us-east-1.amazonaws.com
GO="$HOST/csi-golang/golang1-26@$(d 1)"
AL="$HOST/csi-amazonlinux/amazonlinux-minimal@$(d 2)"
PY="$HOST/csi-python/python3-14@$(d 3)"
PTC="111122223333.dkr.ecr.us-east-1.amazonaws.com/sbe-prd/csi-python/python3-14@$(d 4)"
UNSIGNED="$HOST/csi-golang/golang1-26@$(d 5)"
GO_OLD="$HOST/csi-golang/golang1-26@$(d 6)"
SAN="https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/tags/v0.16.0"
ISS="https://token.actions.githubusercontent.com"
{
  echo "$GO|$SAN|$ISS|sbe-devops/csi-golang"
  echo "$AL|$SAN|$ISS|sbe-devops/csi-amazonlinux"
  echo "$PY|$SAN|$ISS|sbe-devops/csi-python"
  echo "$PTC|$SAN|$ISS|sbe-devops/csi-python"
  echo "$GO_OLD|$SAN|$ISS|sbe-devops/csi-golang"
} > "$tmp/db.good"

# run_case <name> <want rc: 0|1> <want text in output> <dockerfile body> [build_args] [db file]
run_case() {
  local name="$1" want="$2" text="$3" body="$4" bargs="${5:-}" db="${6:-$tmp/db.good}" c="$tmp/case"
  rm -rf "$c"; mkdir -p "$c"
  printf '%s\n' "$body" > "$c/Dockerfile"
  : > "$c/cosign.log"; : > "$c/ghout"
  (cd "$c" && PATH="$tmp/bin:$PATH" COSIGN_LOG="$c/cosign.log" SIGDB="$db" GITHUB_OUTPUT="$c/ghout" \
     DOCKERFILE=Dockerfile BUILD_ARGS="$bargs" IDENTITY_REGEXP="$P_IDENT" ISSUER="$P_ISSUER" REPOSITORIES="$P_REPOS" \
     bash "$tmp/verify.sh") > "$c/out" 2>&1
  local rc=$?
  if [ "$want" = 0 ] && [ "$rc" -ne 0 ]; then bad "$name" "want pass, got rc $rc: $(grep -m2 '::error' "$c/out" | tr '\n' ' ' | cut -c1-300)"; return; fi
  if [ "$want" != 0 ] && [ "$rc" -eq 0 ]; then bad "$name" "want refusal, got pass: $(tail -2 "$c/out" | tr '\n' ' ')"; return; fi
  if ! grep -qF -- "$text" "$c/out"; then bad "$name" "rc $rc as wanted, but no '$text' in: $(tr '\n' ' ' < "$c/out" | cut -c1-300)"; return; fi
  ok "$name"
}
calls() { grep -c '^cosign verify' "$tmp/case/cosign.log"; }
called_with() { grep -qF -- "$1" "$tmp/case/cosign.log"; }
outv() { sed -n 's/^verified=//p' "$tmp/case/ghout"; }   # the verified set the walker hands the boundary

echo "── passing controls ──"
run_case "P1 one CSI base, signed by docker-release for its repository" 0 "✓ all 1 base image(s) verified" "FROM $GO
RUN true"
called_with "--certificate-github-workflow-repository sbe-devops/csi-golang $GO" && ok "P1 cosign was asked for sbe-devops/csi-golang, by the image's own path" || bad "P1 repository" "$(cat "$tmp/case/cosign.log")"
called_with "--certificate-identity-regexp $P_IDENT --certificate-oidc-issuer $ISS" && ok "P1 cosign got the identity regexp and the issuer" || bad "P1 identity" "$(cat "$tmp/case/cosign.log")"
[ "$(outv)" = "${GO##*@}" ] && ok "P1 the verified set handed to the boundary is exactly that digest" || bad "P1 verified output" "'$(outv)'"

run_case "P2 multi-stage: two CSI bases, a stage, COPY --from the stage" 0 "✓ all 2 base image(s) verified" "FROM $GO AS build
RUN go build ./...
FROM $AL
COPY --from=build /out /out
COPY --from=0 /etc/x /etc/x"
[ "$(calls)" = 2 ] && ok "P2 exactly two cosign calls (the stage and the index are not images)" || bad "P2 calls" "$(calls)"
[ "$(outv)" = "$(printf '%s\n' "${GO##*@}" "${AL##*@}" | sort | tr '\n' ' ' | sed 's/ $//')" ] && ok "P2 the verified set is both digests" || bad "P2 verified output" "'$(outv)'"

run_case "P3 a global ARG's default names the base" 0 "✓ all 1 base image(s) verified" "ARG BASE_IMAGE=$PY
FROM \${BASE_IMAGE}"

run_case "P4 build_args overrides the default (csi-golang's shape: ARG with no default)" 0 "✓ all 1 base image(s) verified" "ARG BASE_IMAGE
ARG GO_VERSION
FROM \$BASE_IMAGE" "BASE_IMAGE=$GO
GO_VERSION=1.26.12"
called_with "$GO" && ok "P4 the build_args digest is the one verified" || bad "P4 which digest" "$(cat "$tmp/case/cosign.log")"

run_case "P5 build_args beats a default that is unsigned" 0 "✓ all 1 base image(s) verified" "ARG BASE_IMAGE=$UNSIGNED
FROM \${BASE_IMAGE}" "BASE_IMAGE=$GO"

run_case "P6 a pull-through-cache prefix keeps the namespace" 0 "built from sbe-devops/csi-python" "FROM $PTC"

run_case "P7 lower case, --platform, a continuation, a comment inside it" 0 "✓ all 1 base image(s) verified" "from --platform=\$BUILDPLATFORM \\
# a comment inside the continuation
    $GO as builder
run echo hi"

run_case "P8 a heredoc's body is not an instruction" 0 "✓ all 1 base image(s) verified" "FROM $GO
RUN <<EOF
FROM docker.io/library/alpine:3
EOF
COPY <<-'END' /x
	FROM evil
	END"

run_case "P9 escape=\` and a backtick continuation" 0 "✓ all 1 base image(s) verified" "# escape=\`
FROM \`
  $AL"

run_case "P10 FROM scratch only: nothing to verify" 0 "no base image to verify" "FROM scratch
COPY x /x"
grep -qx 'verified=' "$tmp/case/ghout" && ok "P10 an empty verified set is still written (the boundary then allows no image)" || bad "P10 verified output" "$(cat "$tmp/case/ghout")"

run_case "P11 a tag beside the digest is fine (the digest is what is pulled)" 0 "✓ all 1 base image(s) verified" "FROM ${GO%@*}:latest@$(d 1)"
called_with "--certificate-github-workflow-repository sbe-devops/csi-golang $GO" && ! called_with ":latest@" && ok "P11 cosign verified name@digest, the tag dropped" || bad "P11 ref" "$(cat "$tmp/case/cosign.log")"

run_case "P12 RUN --mount from a stage is skipped" 0 "✓ all 1 base image(s) verified" "FROM $GO AS deps
FROM scratch
RUN --mount=type=bind,from=deps,source=/x,target=/x true"

echo "── the required set: the bases the FINAL stage reaches (PROOF's reverse check) ──"
outr() { sed -n 's/^required=//p' "$tmp/case/ghout"; }
srt() { printf '%s\n' "$@" | sort | tr '\n' ' ' | sed 's/ $//'; }
run_case "R1 an unused stage's base is verified, but not required (BuildKit skips that stage)" 0 "✓ all 2 base image(s) verified" "FROM $AL AS unused
RUN echo never
FROM $GO AS used
RUN echo hi > /o
FROM scratch
COPY --from=used /o /o"
[ "$(outv)" = "$(srt "${GO##*@}" "${AL##*@}")" ] && [ "$(outr)" = "${GO##*@}" ] && ok "R1 verified = both, required = only the used stage's base" || bad "R1 sets" "verified '$(outv)' required '$(outr)'"
run_case "R2 a chain of stages: FROM <stage>, COPY --from=<index>, RUN --mount from=<stage>" 0 "✓ all 3 base image(s) verified" "FROM $GO AS a
FROM a AS b
FROM $AL AS c
FROM $PY
COPY --from=1 /x /x
RUN --mount=type=bind,from=c,target=/c true"
[ "$(outr)" = "$(srt "${GO##*@}" "${AL##*@}" "${PY##*@}")" ] && ok "R2 every base the final stage reaches, through each kind of edge, is required" || bad "R2 required" "'$(outr)'"
run_case "R3 the final stage's own base is required; an earlier unreached one is not" 0 "✓ all 2 base image(s) verified" "FROM $GO AS tools
FROM $AL"
[ "$(outr)" = "${AL##*@}" ] && ok "R3 required = the final stage's base only" || bad "R3 required" "'$(outr)'"
run_case "R4 COPY --from an image in the final stage is required" 0 "✓ all 1 base image(s) verified" "FROM scratch
COPY --from=$GO /x /x"
[ "$(outr)" = "${GO##*@}" ] && ok "R4 required = the image copied from" || bad "R4 required" "'$(outr)'"
echo "── refusals ──"
run_case "F1 a base pinned by tag only" 1 "is not pinned by digest" "FROM ${GO%@*}:latest"
[ "$(calls)" = 0 ] && ok "F1 nothing was verified (refused before cosign)" || bad "F1 calls" "$(calls)"
run_case "F2 an unsigned digest" 1 "is not signed by SBE's docker-release for sbe-devops/csi-golang" "FROM $UNSIGNED"

SAN_MAIN="https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/heads/main"
printf '%s\n' "$UNSIGNED|$SAN_MAIN|$ISS|sbe-devops/csi-golang" > "$tmp/db.main"
run_case "F3 signed by docker-release on a BRANCH, not a tag" 1 "is not signed" "FROM $UNSIGNED" "" "$tmp/db.main"
printf '%s\n' "$UNSIGNED|${SAN}-rc1|$ISS|sbe-devops/csi-golang" > "$tmp/db.suffix"
run_case "F4 a tag with a suffix (v0.16.0-rc1): the pattern is end-anchored" 1 "is not signed" "FROM $UNSIGNED" "" "$tmp/db.suffix"
printf '%s\n' "$UNSIGNED|https://github.com/sbe-devops/container-workflows/.github/workflows/docker-releaseXyml@refs/tags/v0.16.0|$ISS|sbe-devops/csi-golang" > "$tmp/db.dot"
run_case "F5 docker-releaseXyml: the dots are escaped" 1 "is not signed" "FROM $UNSIGNED" "" "$tmp/db.dot"
printf '%s\n' "$UNSIGNED|https://evil.example/https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/tags/v0.16.0|$ISS|sbe-devops/csi-golang" > "$tmp/db.pre"
run_case "F6 a SAN with a prefix: the pattern is start-anchored" 1 "is not signed" "FROM $UNSIGNED" "" "$tmp/db.pre"
printf '%s\n' "$UNSIGNED|https://github.com/fitbooks-io/container-workflows/.github/workflows/docker-release.yml@refs/tags/v0.16.0|$ISS|sbe-devops/csi-golang" > "$tmp/db.org"
run_case "F7 another org's docker-release" 1 "is not signed" "FROM $UNSIGNED" "" "$tmp/db.org"
printf '%s\n' "$UNSIGNED|$SAN|https://accounts.google.com|sbe-devops/csi-golang" > "$tmp/db.iss"
run_case "F8 the right identity from another issuer" 1 "is not signed" "FROM $UNSIGNED" "" "$tmp/db.iss"
printf '%s\n' "$UNSIGNED|$SAN|$ISS|sbe-devops/csi-python" > "$tmp/db.repo"
run_case "F9 a csi-python image under the csi-golang path: the repository binds" 1 "for sbe-devops/csi-golang" "FROM $UNSIGNED" "" "$tmp/db.repo"
run_case "F10 a namespace not on the list (csi-node)" 1 "is not a CSI image: its namespace 'csi-node'" "FROM $HOST/csi-node/node22@$(d 1)"
run_case "F11 Docker Hub, pinned" 1 "is not a CSI image" "FROM golang@$(d 1)"
run_case "F12 a lookalike namespace (csi-golang-evil)" 1 "is not a CSI image" "FROM $HOST/csi-golang-evil/golang1-26@$(d 1)"
run_case "F13 an ARG with no value" 1 "has no value" "ARG BASE_IMAGE
FROM \${BASE_IMAGE}"
run_case "F14 an ARG declared after the first FROM is not global" 1 "has no value" "FROM scratch
ARG LATE=$GO
FROM \${LATE}"
run_case "F15 a substitution form it doesn't resolve" 1 "doesn't resolve" "ARG B=$GO
FROM \${B:+x}"
run_case "F16 COPY --from an image" 1 "is not pinned by digest" "FROM $GO
COPY --from=docker.io/library/alpine:3 /bin/sh /sh"
run_case "F17 RUN --mount from an image" 1 "is not a CSI image" "FROM $GO
RUN --mount=type=bind,from=golang@$(d 9),target=/g true"
run_case "F18 a # syntax= frontend" 1 "pulls a frontend image" "# syntax=docker/dockerfile:1
FROM $GO"
run_case "F19 BUILDKIT_SYNTAX in build_args" 1 "BUILDKIT_SYNTAX" "FROM $GO" "BUILDKIT_SYNTAX=docker/dockerfile:1"
run_case "F20 no FROM at all" 1 "no FROM instruction found" "RUN true"
run_case "F21 an unterminated heredoc" 1 "never ends" "FROM $GO
RUN <<EOF
echo"
run_case "F22 a stage named LATER is still an image here" 1 "'build' is not pinned by digest" "FROM build
FROM $GO AS build"
run_case "F23 one good base, two unsigned: both reported, the job fails" 1 "2 problem(s)" "FROM $GO AS a
FROM $UNSIGNED AS b
FROM $HOST/csi-python/python3-14@$(d 7)"
[ "$(calls)" = 3 ] && ok "F23 every base was checked, not just up to the first failure" || bad "F23 calls" "$(calls)"
mkdir -p "$tmp/case"
if ! (cd "$tmp/case" && PATH="$tmp/bin:$PATH" GITHUB_OUTPUT=/dev/null COSIGN_LOG=/dev/null SIGDB="$tmp/db.good" DOCKERFILE=Nope BUILD_ARGS="" IDENTITY_REGEXP="$P_IDENT" ISSUER="$P_ISSUER" REPOSITORIES="$P_REPOS" bash "$tmp/verify.sh") > "$tmp/o24" 2>&1 \
   && grep -qF "cannot read the Dockerfile 'Nope'" "$tmp/o24"; then ok "F24 a missing Dockerfile fails, by name"; else bad "F24" "$(cat "$tmp/o24")"; fi
run_case "F27 the namespace is the segment BEFORE the image, not anywhere in the path" 1 "its namespace 'extra'" "FROM $HOST/csi-golang/extra/golang1-26@$(d 1)"
echo "── PROOF's 🔁 on 437d8f3: shapes BuildKit reads differently, now refused ──"
run_case "F28 RUN --mount with an upper-case FROM= key (PROOF P1)" 1 "'proofevil:1' is not pinned by digest" "FROM $GO AS b
RUN --mount=type=bind,FROM=proofevil:1,target=/x cat /x/marker"
run_case "F29 a mixed-case From= key" 1 "is not a CSI image" "FROM $GO
RUN --mount=type=bind,From=golang@$(d 9),target=/x true"
run_case "F30 a quoted \"<<EOF\" is not a heredoc (PROOF P3)" 1 "a \`<<\` that base_verify can't place" "FROM $GO AS b
RUN echo \"<<EOF\"
FROM proofevil:1 AS e
FROM b
COPY --from=e /marker /m
RUN true \\
EOF"
[ "$(calls)" = 0 ] && ok "F30 it stopped before verifying anything" || bad "F30 calls" "$(calls)"
run_case "F31 a mid-word x<<EOF is not a heredoc (PROOF P4)" 1 "can't place" "FROM $GO AS b
RUN echo x<<EOF
FROM proofevil:1 AS e
EOF"
run_case "F32 a heredoc word beside other quoting" 1 "can't place" "FROM $GO
RUN cat <<EOF > \"/a b\"
FROM proofevil:1
EOF"
run_case "F33 << on an instruction that takes no heredoc (ENV)" 1 "can't place" "FROM $GO
ENV X=<<EOF"
run_case "F34 a quoted --mount" 1 "is quoted or has no value" "FROM $GO
RUN --mount=\"type=bind,from=proofevil:1,target=/x\" true"
run_case "F35 COPY --FROM= in upper case is still checked" 1 "'proofevil:1' is not pinned" "FROM $GO
COPY --FROM=proofevil:1 /m /m"
run_case "F36 a --from with no value" 1 "is quoted or has no value" "FROM $GO
COPY --from /m /m"
run_case "F37 a ref that would read as a cosign flag (PROOF nit)" 1 "doesn't start with a letter or digit" "ARG B=--output-file=/x/csi-golang/y@$(d 1)
FROM \${B}"
run_case "F38 a heredoc-shaped word on LABEL is not a heredoc" 1 "can't place" "FROM $GO
LABEL <<EOF
FROM proofevil:1
EOF"
run_case "P13 accepted heredocs: <<\"EOF\", <<-EOF with tabs, cat <<EOF >/x, two on one line" 0 "✓ all 1 base image(s) verified" "FROM $GO
RUN <<\"EOF\"
FROM docker.io/library/alpine:3
EOF
RUN cat <<-EOF >/etc/x
	FROM evil
	EOF
COPY <<A <<B /dst/
FROM a
A
FROM b
B"
run_case "P14 a --mount with no from= (cache) needs nothing" 0 "✓ all 1 base image(s) verified" "FROM $GO
RUN --mount=type=cache,target=/root/.cache --network=none true"
echo "── PROOF's 🔁 on 61afe44: a TAB after the instruction word, and words that aren't instructions ──"
TAB="$(printf '\t')"
run_case "N10 FROM<TAB>image is a FROM (PROOF: the final image's base)" 1 "'proofevil:1' is not pinned by digest" "FROM $GO AS b
RUN echo built > /out
FROM${TAB}proofevil:1
COPY --from=b /out /out"
run_case "N7 RUN<TAB>--mount from= an image" 1 "'proofevil:1' is not pinned by digest" "FROM $GO
RUN${TAB}--mount=type=bind,from=proofevil:1,target=/x cat /x/marker"
run_case "N9 COPY<TAB>--from= an image" 1 "'proofevil:1' is not pinned by digest" "FROM $GO AS b
COPY${TAB}--from=proofevil:1 /marker /m"
run_case "N11 a TAB-separated stage name is still recorded" 0 "✓ all 1 base image(s) verified" "FROM${TAB}$GO${TAB}AS${TAB}b
FROM scratch
COPY --from=b /x /x"
run_case "N12 a word that is not an instruction fails" 1 "'FRM' is not a Dockerfile instruction" "FROM $GO
FRM proofevil:1"
run_case "F25 a malformed build_args line" 1 "is not KEY=VALUE" "FROM $GO" "just-a-word"
run_case "F26 a crashed parse is not a pass (FROM with junk)" 1 "cannot parse FROM" "FROM $GO junk"

# The checksum step: a binary that isn't cosign v3.1.4 is refused.
printf '#!/bin/sh\necho not cosign\n' > "$tmp/bin/cosign-fake"; chmod +x "$tmp/bin/cosign-fake"
mkdir -p "$tmp/fakebin"; cp "$tmp/bin/cosign-fake" "$tmp/fakebin/cosign"
if PATH="$tmp/fakebin:$PATH" bash "$tmp/checksum.sh" > "$tmp/ck" 2>&1; then bad "C1 any cosign binary is refused" "it passed"
elif grep -qF "not v3.1.4's" "$tmp/ck"; then ok "C1 a cosign binary that isn't v3.1.4 is refused"; else bad "C1" "$(cat "$tmp/ck")"; fi

echo "── the boundary: every image in the build's provenance was verified ──"
BNAME='Every image the test build pulled was verified (base_verify)'
BOUNDARY="$(step run "$BNAME")" || exit 2
printf '%s\n' "$BOUNDARY" > "$tmp/boundary.sh"
DG="${GO##*@}" DE="$(d 8)"
V02='"buildType":"https://mobyproject.org/buildkit@v1"'
mat() { printf '{"uri":"pkg:docker/%s","digest":{"sha256":"%s"}}' "$1" "${2#sha256:}"; }
# bcase <name> <want rc> <want text> <VERIFIED> <METADATA json>
bcase() {  # ... [REQUIRED]
  (VERIFIED="$4" METADATA="$5" REQUIRED="${6:-}" bash "$tmp/boundary.sh") > "$tmp/bout" 2>&1
  local rc=$?
  if [ "$2" = 0 ] && [ "$rc" -ne 0 ]; then bad "$1" "want pass, got rc $rc: $(grep -m1 '::error' "$tmp/bout" | cut -c1-300)"; return; fi
  if [ "$2" != 0 ] && [ "$rc" -eq 0 ]; then bad "$1" "want refusal, got pass: $(tail -1 "$tmp/bout")"; return; fi
  if ! grep -qF -- "$3" "$tmp/bout"; then bad "$1" "rc $rc as wanted, but no '$3' in: $(tr '\n' ' ' < "$tmp/bout" | cut -c1-300)"; return; fi
  ok "$1"
}
bcase "B1 every image pulled was verified" 0 "✓ BuildKit pulled 1 image(s), every one verified" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "$HOST/csi-golang/golang1-26?digest=$DG" "$DG")]}}"
bcase "B2 FROM scratch: no materials at all" 0 "✓ BuildKit pulled 0 image(s)" "" \
  "{\"buildx.build.provenance\":{$V02,\"invocation\":{}}}"
bcase "B3 a non-image material (git) is listed, not checked" 0 "not an image, not checked here: https://github.com/x/y.git" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "$HOST/csi-golang/golang1-26" "$DG"),{\"uri\":\"https://github.com/x/y.git\",\"digest\":{\"sha1\":\"ab\"}}]}}"
bcase "B4 SLSA v1 resolvedDependencies, verified" 0 "every one verified" "$DG" \
  "{\"buildx.build.provenance\":{\"buildDefinition\":{\"buildType\":\"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md\",\"resolvedDependencies\":[$(mat "x/csi-golang/y" "$DG")]}}}"
bcase "B5 an image pulled but never verified (what N10 does)" 1 "which base_verify never verified" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "$HOST/csi-golang/golang1-26" "$DG"),$(mat "docker.io/library/proofevil@1" "$DE")]}}"
bcase "B6 SLSA v1, an unverified image" 1 "never verified" "$DG" \
  "{\"buildx.build.provenance\":{\"buildDefinition\":{\"buildType\":\"https://github.com/moby/buildkit/blob/master/docs/attestations/slsa-definitions.md\",\"resolvedDependencies\":[$(mat "proofevil@1" "$DE")]}}}"
bcase "B7 an image material with no digest" 1 "with no digest in its provenance" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[{\"uri\":\"pkg:docker/proofevil@1\"}]}}"
bcase "B8 no metadata at all" 1 "holds no provenance" "$DG" ""
bcase "B9 metadata that isn't JSON" 1 "holds no provenance" "$DG" "{not json"
bcase "B10 metadata without provenance" 1 "holds no provenance" "$DG" '{"containerimage.digest":"sha256:00"}'
bcase "B11 a provenance shape it doesn't know" 1 "a shape base_verify doesn't know" "$DG" \
  "{\"buildx.build.provenance\":{\"buildType\":\"https://example.com/other\",\"materials\":[]}}"
bcase "B12 materials that aren't a list" 1 "are not a list of entries" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":{\"uri\":\"pkg:docker/x\"}}}"
bcase "B13 a malformed verified set fails, even when every material matches" 1 "the verified set is not a list of digests" "junk $DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "x/csi-golang/y" "$DG")]}}"
bcase "B14 nothing verified, an image pulled" 1 "never verified" "" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "x/csi-golang/y" "$DG")]}}"

bcase "B15 the reverse check: every required base IS in the record" 0 "every one verified" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "x/csi-golang/y" "$DG")]}}" "$DG"
bcase "B16 a required base missing from the record fails (a partial record)" 1 "doesn't record pulling it" "$DG $DE" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "x/csi-golang/y" "$DG")]}}" "$DG $DE"
bcase "B17 no materials at all, with a required base: not \"0 images pulled\" (PROOF)" 1 "doesn't record pulling it" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"invocation\":{}}}" "$DG"
bcase "B18 a required digest that was never verified" 1 "not a subset of the verified set" "$DG" \
  "{\"buildx.build.provenance\":{$V02,\"materials\":[$(mat "x/csi-golang/y" "$DG")]}}" "$DG $DE"

echo "── wiring ──"
python3 - "$wf" > "$tmp/wiring" 2>&1 <<'PY'
import sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
inp = w[True]["workflow_call"]["inputs"]["base_verify"]
steps = w["jobs"]["build"]["steps"]
names = [s.get("name") for s in steps]
bv = [s for s in steps if "(base_verify)" in (s.get("name") or "")]
def check(cond, msg):
    print(("✅ " if cond else "❌ FAIL  ") + msg)
check(inp.get("type") == "boolean" and inp.get("default") is False and inp.get("required") is False, "W1 base_verify is an optional boolean, default false")
gate = {"Install cosign (base_verify)": "inputs.base_verify", "cosign is v3.1.4, by checksum (base_verify)": "inputs.base_verify",
        "Verify the base images (base_verify)": "inputs.base_verify",
        "Every image the test build pulled was verified (base_verify)": "inputs.base_verify",
        "Every image the push build pulled was verified (base_verify)": "inputs.base_verify && inputs.push && inputs.verify_command == ''"}
check(len(bv) == 5 and all(gate.get(s["name"]) == s.get("if") for s in bv), "W2 the five base_verify steps of the build job are each gated on base_verify, exactly")
# The boundary (ORCA's ruling): after EVERY build, in both jobs, before anything is signed, tagged or released.
pj = w["jobs"]["push"]["steps"]; pnames = [s.get("name") for s in pj]
BN_T, BN_P = "Every image the test build pulled was verified (base_verify)", "Every image the push build pulled was verified (base_verify)"
bodies = {steps[names.index(BN_T)]["run"], steps[names.index(BN_P)]["run"], pj[pnames.index(BN_P)]["run"]}
check(len(bodies) == 1, "W11 the three boundary steps run one identical body")
t = names.index(BN_T)
check(names.index("Build (load for testing)") < t < names.index("The tested manifest") and t < names.index("Push to ECR"), "W12 the test-build boundary runs right after the test build, before anything else uses it or pushes")
check(steps[t]["env"] == {"METADATA": "${{ steps.build.outputs.metadata }}", "VERIFIED": "${{ steps.base_verify.outputs.verified }}", "REQUIRED": "${{ steps.base_verify.outputs.required }}"}, "W13 ...on that build's own metadata and the walker's verified set")
pb = names.index(BN_P)
later = [names.index(n) for n in ("The pushed image is the tested image", "Sign image", "Attest SBOM", "Sign the arm64 image", "Tag the release", "Record the digest")]
check(names.index("Push to ECR") < pb < min(later), "W14 the build job's push boundary runs after its push build, before the manifest check, signing and the tag")
check(steps[pb]["env"] == {"METADATA": "${{ steps.push.outputs.metadata }}", "VERIFIED": "${{ steps.base_verify.outputs.verified }}", "REQUIRED": "${{ steps.base_verify.outputs.required }}"}, "W15 ...on the push build's own metadata")
qb = pnames.index(BN_P)
plater = [pnames.index(n) for n in ("The pushed image is the tested image", "Sign image", "Attest SBOM", "Tag the release")]
check(pnames.index("Push to ECR") < qb < min(plater) and pj[qb].get("if") == "inputs.base_verify", "W16 the push job's boundary runs after its push build, before the manifest check, signing and the tag")
check(pj[qb]["env"] == {"METADATA": "${{ steps.push.outputs.metadata }}", "VERIFIED": "${{ needs.build.outputs.base_verified }}", "REQUIRED": "${{ needs.build.outputs.base_required }}"}
      and w["jobs"]["build"]["outputs"].get("base_verified") == "${{ steps.base_verify.outputs.verified }}"
      and w["jobs"]["build"]["outputs"].get("base_required") == "${{ steps.base_verify.outputs.required }}", "W17 ...on its own build's metadata and the build job's verified set")
bp = [s for s in steps if s.get("id") == "push"][0]["with"]
check(all("provenance" not in s.get("with", {}) for s in steps + pj if "build-push-action" in str(s.get("uses", ""))), "W18 no build changes its provenance setting: the boundary reads buildx metadata, nothing pushed or attested changes")
v = names.index("Verify the base images (base_verify)")
check(names.index("Login to ECR") < v and names.index("Login to base image ECR") < v, "W3 the check runs after both registry logins")
check(v < names.index("Build (load for testing)") and all(i > v for i, s in enumerate(steps) if "build-push-action" in str(s.get("uses", ""))), "W4 the check runs before every build in the job")
check(names.index("Install cosign (base_verify)") < names.index("cosign is v3.1.4, by checksum (base_verify)") < v, "W5 install, then checksum, then verify")
e = steps[v]["env"]
check(e.get("IDENTITY_REGEXP") == r"^https://github\.com/sbe-devops/container-workflows/\.github/workflows/docker-release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$", "W6 the identity regexp is the literal constant")
check(e.get("ISSUER") == "https://token.actions.githubusercontent.com", "W7 the issuer is GitHub's, exactly")
import json
check(json.loads(e.get("REPOSITORIES", "{}")) == {"csi-amazonlinux": "sbe-devops/csi-amazonlinux", "csi-golang": "sbe-devops/csi-golang", "csi-python": "sbe-devops/csi-python"}, "W8 the repository map is exactly the three CSI repositories")
check(e.get("DOCKERFILE") == "${{ inputs.dockerfile }}" and e.get("BUILD_ARGS") == "${{ inputs.build_args }}", "W9 it reads the same Dockerfile and build_args as the build")
b = [s for s in steps if s.get("name") == "Build (load for testing)"][0]["with"]
check(b.get("file") == "${{ inputs.dockerfile }}" and b.get("build-args") == "${{ inputs.build_args }}", "W10 ...which are what the build itself uses")
PY
while IFS= read -r l; do
  case "$l" in "✅ "*) ok "${l#✅ }" ;; "❌ FAIL  "*) bad "${l#❌ FAIL  }" "wiring" ;; *) bad "wiring harness" "$l" ;; esac
done < "$tmp/wiring"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
