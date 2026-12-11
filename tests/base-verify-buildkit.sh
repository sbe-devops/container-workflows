#!/usr/bin/env bash
# tests/base-verify-buildkit.sh [workflow]: the walker against REAL BuildKit (PROOF's 🔁 on #39 @ 437d8f3).
#
# The property: for every fixture Dockerfile, EITHER base_verify refuses it, OR every image BuildKit actually
# pulled is one base_verify verified. "Pulled" is BuildKit's own record: the build's SLSA provenance (mode=max),
# every pkg:docker material. So a parser difference between the walker and BuildKit shows up as an image in the
# provenance that the walker never sent to cosign, whatever shape the Dockerfile has.
#
# And it must be able to fail: each `evil:` fixture is built ANYWAY, and its provenance must hold an image that
# isn't the base (BuildKit really pulls it), so the walker's refusal is what stands between it and the build.
# Against the walker at 437d8f3, PROOF's three shapes break the property (run it with that file to see).
# And the BOUNDARY (the step after each build, reading this provenance) must fail every evil fixture by itself,
# with the walker forced to pass: that is what makes it the boundary and the walker only the early check.
#
# Signatures are not under test here (tests/base-verify.sh and the canary do that): cosign is a stub that
# accepts every ref and logs it. Needs docker with buildx, a registry at $REGISTRY reachable from the builder,
# and python3 with PyYAML.
#
# env: REGISTRY (host:port, default localhost:5000), BUILDER (a docker-container buildx builder that reaches it).
# shellcheck disable=SC2015  # `cond && ok … || bad …`: ok and bad only print and count, they never fail
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
wf="${1:-$here/../.github/workflows/docker-release.yml}"
REG="${REGISTRY:-localhost:5000}"
builder=(); [ -n "${BUILDER:-}" ] && builder=(--builder "$BUILDER")
tmp="$(mktemp -d "${TMPDIR:-/tmp}/bvbk.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0
ok()  { printf '✅ %s\n' "$1"; pass=$((pass + 1)); }
bad() { printf '❌ FAIL  %s\n        %s\n' "$1" "$2"; fail=$((fail + 1)); }

python3 - "$wf" "$tmp" <<'PY' || exit 2
import json, sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
s = [s for s in w["jobs"]["build"]["steps"] if s.get("name") == "Verify the base images (base_verify)"]
assert len(s) == 1, s
open(sys.argv[2] + "/verify.sh", "w").write(s[0]["run"])
b = [s for s in w["jobs"]["build"]["steps"] if s.get("name") == "Every image the test build pulled was verified (base_verify)"]
assert len(b) == 1, b
open(sys.argv[2] + "/boundary.sh", "w").write(b[0]["run"])
json.dump({k: s[0]["env"][k] for k in ("IDENTITY_REGEXP", "ISSUER", "REPOSITORIES")}, open(sys.argv[2] + "/policy.json", "w"))
PY
pol() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$tmp/policy.json" "$1"; }
mkdir -p "$tmp/bin"
cat > "$tmp/bin/cosign" <<'STUB'
#!/usr/bin/env bash
for a in "$@"; do last="$a"; done
echo "$last" >> "$VERIFIED_LOG"
STUB
chmod +x "$tmp/bin/cosign"

# ── the images: a CSI-shaped base with a shell (one linux/arm64 manifest, so its digest is the one pulled),
#    and an unverified image holding a marker ──
src="public.ecr.aws/docker/library/registry@sha256:82f6ff4a7f982960c8aa51617fea3aabc485df6e55cce80d22deb1de36f1bc3c"
child="$(docker buildx imagetools inspect --raw "$src" | python3 -c 'import json,sys
m=[x["digest"] for x in json.load(sys.stdin)["manifests"] if x["platform"]["os"]=="linux" and x["platform"]["architecture"]=="arm64"]
assert len(m)==1, m; print(m[0])')" || { echo "no arm64 manifest in $src"; exit 2; }
BASE_REPO="$REG/sbe-prd/csi-golang/golang1-26"
docker buildx imagetools create --tag "$BASE_REPO:bk" "${src%@*}@$child" >/dev/null || exit 2
BASE="$BASE_REPO@$child"
# INFRA's 🟡 on #39: CSI consumers pin the multi-arch INDEX digest (the signed one), not the arm64 child. A real
# two-platform index, built HERE from the arm64 child above and a tiny linux/amd64 image built locally, so nothing
# more is fetched upstream (copying the whole upstream index fetched every platform, and public ECR rate-limited the
# runner: CI on #40, `toomanyrequests`). BuildKit on this arm64 runner resolves the index to the arm64 child.
actx="$tmp/amd64ctx"; mkdir -p "$actx"; echo amd64 > "$actx/p"; printf 'FROM scratch\nCOPY p /p\n' > "$actx/Dockerfile"
docker buildx build "${builder[@]}" --platform linux/amd64 --provenance=false -q \
  --output "type=image,name=$BASE_REPO:amd64,push=true" "$actx" >/dev/null || exit 2
amd="$(docker buildx imagetools inspect --raw "$BASE_REPO:amd64" | python3 -c 'import hashlib,sys; print("sha256:" + hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
docker buildx imagetools create --tag "$BASE_REPO:idx" "$BASE_REPO@$child" "$BASE_REPO@$amd" >/dev/null || exit 2
idx="$(docker buildx imagetools inspect --raw "$BASE_REPO:idx" | python3 -c 'import hashlib,sys,json; b=sys.stdin.buffer.read(); m=json.loads(b); assert len(m["manifests"]) == 2, m; print("sha256:" + hashlib.sha256(b).hexdigest())')" || exit 2
BASE_IDX="$BASE_REPO@$idx"
echo "index $BASE_IDX (linux/arm64 $child, linux/amd64 $amd)"
ctx="$tmp/evilctx"; mkdir -p "$ctx"; echo UNVERIFIED-IMAGE-CONTENT > "$ctx/marker"
printf 'FROM scratch\nCOPY marker /marker\n' > "$ctx/Dockerfile"
docker buildx build "${builder[@]}" --platform linux/arm64 --provenance=false -q \
  --output "type=image,name=$REG/proofevil:1,push=true" "$ctx" >/dev/null || exit 2
EVIL="$REG/proofevil:1"
echo "base $BASE, unverified $EVIL"

# fixture <kind: good|evil> <name> <Dockerfile, with @BASE@ and @EVIL@>
fixture() {
  local kind="$1" name="$2" c="$tmp/f"
  rm -rf "$c"; mkdir -p "$c"
  printf '%s\n' "$3" | sed -e "s#@BASE_IDX@#$BASE_IDX#g" -e "s#@BASE@#$BASE#g" -e "s#@EVIL@#$EVIL#g" > "$c/Dockerfile"
  : > "$c/verified"; : > "$c/ghout"
  (cd "$c" && PATH="$tmp/bin:$PATH" VERIFIED_LOG="$c/verified" GITHUB_OUTPUT="$c/ghout" DOCKERFILE=Dockerfile BUILD_ARGS="" \
     IDENTITY_REGEXP="$(pol IDENTITY_REGEXP)" ISSUER="$(pol ISSUER)" REPOSITORIES="$(pol REPOSITORIES)" \
     bash "$tmp/verify.sh") > "$c/walker" 2>&1
  local rc=$?
  # Built as docker-release's test build is: buildx's defaults, no provenance flag, no metadata env.
  if ! docker buildx build "${builder[@]}" --platform linux/arm64 --no-cache \
        --metadata-file "$c/meta.json" --output "type=oci,dest=$c/out.tar" "$c" > "$c/build" 2>&1; then
    bad "$name" "BuildKit could not build the fixture: $(tail -3 "$c/build" | tr '\n' ' ' | cut -c1-300)"; return
  fi
  # Every image BuildKit pulled, by digest, from its own provenance (SLSA v0.2 materials or v1 resolvedDependencies).
  if ! python3 - "$c/meta.json" > "$c/pulled" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
prov = m.get("buildx.build.provenance") or {}
out = set()
def walk(o):
    if isinstance(o, dict):
        if str(o.get("uri", "")).startswith("pkg:docker/") and isinstance(o.get("digest"), dict) and o["digest"].get("sha256"):
            out.add("sha256:" + o["digest"]["sha256"])
        for v in o.values(): walk(v)
    elif isinstance(o, list):
        for v in o: walk(v)
walk(prov)
if not prov:
    sys.exit("no provenance in the metadata file")
print("\n".join(sorted(out)))
PY
  then bad "$name" "no provenance read: $(head -c 300 "$c/pulled")"; return; fi
  local base_d="${BASE##*@}" unverified="" d
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    grep -qF "@$d" "$c/verified" || unverified="$unverified $d"
  done < "$c/pulled"
  local others; others="$(grep -vcxF "$base_d" "$c/pulled")"
  if [ "$rc" -eq 0 ] && [ -n "$unverified" ]; then
    bad "$name" "base_verify PASSED, but BuildKit pulled unverified:$unverified (walker: $(tail -1 "$c/walker"))"; return
  fi
  if [ "$kind" = evil ] && [ "$others" -eq 0 ]; then
    bad "$name" "the fixture is vacuous: BuildKit pulled nothing but the base"; return
  fi
  if [ "$kind" = good ] && [ "$rc" -ne 0 ]; then
    bad "$name" "base_verify refused a fixture it should accept: $(grep -m1 '::error' "$c/walker" | cut -c1-300)"; return
  fi
  # THE BOUNDARY, the shipped step on this real build's metadata. (a) With the walker's own verified set: it
  # must pass a good fixture. (b) With the walker MADE TO PASS (the verified set is just the base, as a walker
  # that misread the file would hand over): it must fail every evil fixture by itself (ORCA's test for #39).
  local meta brc_own=-1 brc_forced
  meta="$(cat "$c/meta.json")"
  if [ "$rc" -eq 0 ]; then
    (VERIFIED="$(sed -n 's/^verified=//p' "$c/ghout")" REQUIRED="$(sed -n 's/^required=//p' "$c/ghout")" \
       METADATA="$meta" bash "$tmp/boundary.sh") > "$c/b_own" 2>&1; brc_own=$?
  fi
  (VERIFIED="$base_d ${BASE_IDX##*@}" METADATA="$meta" bash "$tmp/boundary.sh") > "$c/b_forced" 2>&1; brc_forced=$?
  if [ "$kind" = good ] && [ "$brc_own" -ne 0 ]; then
    bad "$name" "the boundary refused a good build: $(grep -m1 '::error' "$c/b_own" | cut -c1-300)"; return
  fi
  if [ "$kind" = evil ] && { [ "$brc_forced" -eq 0 ] || ! grep -qF "never verified" "$c/b_forced"; }; then
    bad "$name" "with the walker made to pass, the boundary did NOT fail: $(tail -2 "$c/b_forced" | tr '\n' ' ' | cut -c1-300)"; return
  fi
  if [ "$kind" = good ] && [ "$brc_forced" -ne 0 ]; then
    bad "$name" "the boundary refused a good build given the base's digest: $(grep -m1 '::error' "$c/b_forced" | cut -c1-300)"; return
  fi
  if [ "$rc" -eq 0 ]; then ok "$name: walker and boundary pass; BuildKit pulled only verified images ($(grep -c . "$c/pulled"))"
  else ok "$name: walker refused ($(grep -m1 '::error' "$c/walker" | sed 's/.*base_verify:://' | cut -c1-90)); with the walker forced to pass, the boundary refused too ($(grep -m1 'never verified' "$c/b_forced" | sed 's/.*BuildKit pulled //' | cut -c1-70))"; fi
}

fixture good "G1 one base" "FROM @BASE@
RUN true"
fixture good "G2 two stages, COPY --from a stage" "FROM @BASE@ AS b
RUN echo hi > /o
FROM @BASE@
COPY --from=b /o /o"
fixture good "G4 a base pinned by its multi-arch INDEX digest (how CSI consumers pin; INFRA on #39)" "FROM @BASE_IDX@
RUN true"
grep -qF "${BASE_IDX##*@}" "$tmp/f/pulled" && ok "G4 BuildKit's record holds the INDEX digest itself, so the verified set and the reverse check match it" \
  || bad "G4 index digest" "the provenance records $(tr '\n' ' ' < "$tmp/f/pulled"), not the index ${BASE_IDX##*@}"
fixture good "G5 an unused stage: its base isn't pulled, and the reverse check doesn't require it" "FROM @BASE_IDX@ AS unused
RUN echo never
FROM @BASE@ AS used
RUN echo hi > /o
FROM scratch
COPY --from=used /o /o"
! grep -qF "${BASE_IDX##*@}" "$tmp/f/pulled" && ok "G5 the unused stage's base is not in BuildKit's record (measured), yet the boundary passes" \
  || bad "G5" "the unused stage's base was pulled after all: $(tr '\n' ' ' < "$tmp/f/pulled")"
fixture good "G3 a heredoc whose body names an image (not pulled)" "FROM @BASE@
RUN <<EOF
echo FROM @EVIL@
EOF
RUN true"
fixture evil "E1 PROOF P1: --mount with FROM=" "FROM @BASE@ AS b
RUN --mount=type=bind,FROM=@EVIL@,target=/x cat /x/marker"
fixture evil "E2 PROOF P3: a quoted \"<<EOF\"" "FROM @BASE@ AS b
RUN echo \"<<EOF\"
FROM @EVIL@ AS e
FROM b
COPY --from=e /marker /m
RUN true \\
EOF"
fixture evil "E3 PROOF P4: x<<EOF" "FROM @BASE@ AS b
RUN echo x<<EOF
FROM @EVIL@ AS e
FROM b
COPY --from=e /marker /m
RUN true \\
EOF"
fixture evil "E4 COPY --from an image" "FROM @BASE@
COPY --from=@EVIL@ /marker /m"
TAB="$(printf '\t')"
fixture evil "E6 PROOF N10: FROM<TAB>image, the final image's base" "FROM @BASE@ AS b
RUN echo built > /out
FROM${TAB}@EVIL@
COPY --from=b /out /out"
fixture evil "E7 PROOF N7: RUN<TAB>--mount from= an image" "FROM @BASE@
RUN${TAB}--mount=type=bind,from=@EVIL@,target=/x cat /x/marker"
fixture evil "E8 PROOF N9: COPY<TAB>--from= an image" "FROM @BASE@
COPY${TAB}--from=@EVIL@ /marker /m"
fixture evil "E5 a plain FROM of an unverified image" "FROM @EVIL@ AS e
FROM @BASE@
COPY --from=e /marker /m"

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ] && [ "$pass" -gt 0 ]
