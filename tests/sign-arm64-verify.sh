#!/usr/bin/env bash
# test.yml `sign-arm64`: after docker-release's sign/attest actions ran on BOTH the index and its
# linux/arm64 manifest, check them the way verify-signatures.yml does (cosign v3.1.4, the legacy
# layout, an exact identity and issuer, then the CycloneDX attestation), and check that the
# controls FAIL: a wrong identity, a wrong issuer, and an image nobody signed.
#
# And the SOURCE REPOSITORY binding (verify-signatures' signer-map "repository", fitbooks-io/mcp#20), MEASURED
# on a real Fulcio certificate: --certificate-github-workflow-repository with this run's repository passes on
# the signature AND the attestation; another repository fails on both; and the comparison is exact, so a
# differently-cased owner fails too (GitHub treats names case-insensitively; the certificate does not).
# And no PREFIX match in either direction (PROOF on #36): a certificate from `<repo>-evil` must not pass a
# pin of `<repo>`. Measured both ways here, since this run's certificate is fixed: pinning a truncation of
# this repository (the certificate extends the pin) and pinning this repository plus `-evil` (the pin
# extends the certificate) must each fail, on the signature and the attestation.
#
# env: REPO (registry/repository), INDEX, CHILD, UNSIGNED (sha256 digests),
#      GITHUB_WORKFLOW_REF (set by the runner: the identity this job signed as),
#      GITHUB_REPOSITORY (set by the runner: the token's `repository` claim, the certificate's source repo).
set -euo pipefail

for d in "$INDEX" "$CHILD" "$UNSIGNED"; do
  [[ "$d" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "::error::not a digest: '$d'"; exit 1; }
done
[ "$INDEX" != "$CHILD" ] || { echo "::error::the index and the child are one digest: provenance was off, so this tests nothing"; exit 1; }
[ -n "${GITHUB_WORKFLOW_REF:-}" ] || { echo "::error::GITHUB_WORKFLOW_REF is unset"; exit 1; }
[ -n "${GITHUB_REPOSITORY:-}" ] || { echo "::error::GITHUB_REPOSITORY is unset"; exit 1; }

IDENT="https://github.com/${GITHUB_WORKFLOW_REF}"
ISSUER="https://token.actions.githubusercontent.com"
WRONG_IDENT="https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/heads/main"
WRONG_ISSUER="https://accounts.google.com"
# verify-signatures.yml's LAYOUT, verbatim: the signer (security-actions, cosign v2) writes legacy tags.
LAYOUT=(--new-bundle-format=false --experimental-oci11=false)

bad=0
check() { # check <want: pass|fail> <label> <cosign args...>
  local want="$1" label="$2"; shift 2
  if cosign "$@" >/dev/null 2>"$RUNNER_TEMP/cosign.err"; then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    echo "  ✅ $label: $got"
  else
    echo "  🔴 $label: $got, want $want: $(tail -1 "$RUNNER_TEMP/cosign.err" | cut -c1-300)"
    bad=$((bad + 1))
  fi
}

echo "identity: $IDENT"
for kind in INDEX CHILD; do
  ref="${REPO}@${!kind}"
  check pass "$kind signature, exact identity" verify "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "$ref"
  check pass "$kind CycloneDX attestation, exact identity" verify-attestation --type cyclonedx "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "$ref"
done
ref="${REPO}@${CHILD}"
check fail "CHILD signature, wrong identity" verify "${LAYOUT[@]}" --certificate-identity "$WRONG_IDENT" --certificate-oidc-issuer "$ISSUER" "$ref"
check fail "CHILD attestation, wrong identity" verify-attestation --type cyclonedx "${LAYOUT[@]}" --certificate-identity "$WRONG_IDENT" --certificate-oidc-issuer "$ISSUER" "$ref"
check fail "CHILD signature, wrong issuer" verify "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$WRONG_ISSUER" "$ref"
# The source repository (cosign's GitHub Workflow Repository extension, 1.3.6.1.4.1.57264.1.5).
SRC=(--certificate-github-workflow-repository "$GITHUB_REPOSITORY")
WRONG_SRC=(--certificate-github-workflow-repository "${GITHUB_REPOSITORY%%/*}/not-${GITHUB_REPOSITORY#*/}")
SHORT_SRC=(--certificate-github-workflow-repository "${GITHUB_REPOSITORY%?}")
EVIL_SRC=(--certificate-github-workflow-repository "${GITHUB_REPOSITORY}-evil")
CASE_SRC=(--certificate-github-workflow-repository "$(printf '%s' "${GITHUB_REPOSITORY%%/*}" | tr '[:lower:]' '[:upper:]')/${GITHUB_REPOSITORY#*/}")
check pass "CHILD signature, exact identity + this repository" verify "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${SRC[@]}" "$ref"
check pass "CHILD attestation, exact identity + this repository" verify-attestation --type cyclonedx "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${SRC[@]}" "$ref"
check fail "CHILD signature, exact identity + ANOTHER repository" verify "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${WRONG_SRC[@]}" "$ref"
check fail "CHILD attestation, exact identity + ANOTHER repository" verify-attestation --type cyclonedx "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${WRONG_SRC[@]}" "$ref"
for kind in verify verify-attestation; do
  t=(); [ "$kind" = verify ] || t=(--type cyclonedx)
  check fail "CHILD $kind, pin is a PREFIX of the certificate's repository (${GITHUB_REPOSITORY%?})" "$kind" ${t[@]+"${t[@]}"} "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${SHORT_SRC[@]}" "$ref"
  check fail "CHILD $kind, pin EXTENDS the certificate's repository (${GITHUB_REPOSITORY}-evil)" "$kind" ${t[@]+"${t[@]}"} "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${EVIL_SRC[@]}" "$ref"
done
check fail "CHILD signature, this repository with the owner upper-cased" verify "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "${CASE_SRC[@]}" "$ref"
ref="${REPO}@${UNSIGNED}"
check fail "UNSIGNED image (control), exact identity" verify "${LAYOUT[@]}" --certificate-identity "$IDENT" --certificate-oidc-issuer "$ISSUER" "$ref"

if [ "$bad" -ne 0 ]; then echo "🔴 $bad case(s) wrong"; exit 1; fi
echo "✅ both digests verify by the exact identity; wrong identity, wrong issuer and unsigned all fail"
echo "✅ the source repository binds the signature and the attestation; another, a re-cased and a prefix-related repository all fail"
