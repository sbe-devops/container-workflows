# Changelog

All notable changes to this project are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [semver](https://semver.org/).

---

## [Unreleased]

### Security

- **Every third-party action is pinned by its full commit SHA**, with a `# vX.Y.Z` comment (CE-2026-12-14-03, the tj-actions/changed-files tag-hijack pattern). A tag can be moved to other code; a commit can't. `docker-release.yml`'s job holds a cross-account ECR push role and the signing step, and 9 of its `uses:` were floating tags.
  - **28 refs pinned in 6 workflows, to the commit each floating major tag named on 12-14**, so no behaviour changes: `actions/checkout` v6.1.0 and v5.1.0, `aws-actions/configure-aws-credentials` v6.3.2, `aws-actions/amazon-ecr-login` v2.2.1, `docker/build-push-action` v7.4.0, `docker/setup-buildx-action` v4.4.1, `actions/create-github-app-token` v3.4.0.
  - SBE's own `sbe-devops/*` actions stay on exact `vX.Y.Z` tags, which the org ruleset makes immutable.
- **A CI check keeps it that way:** `tests/pins.py` reads every `uses` as GitHub does (`yaml.safe_load`, every mapping: steps, reusable-workflow jobs, composite actions, any YAML spelling) and refuses any that can move: a floating tag, a branch, a short SHA, a SHA with no version comment, or an SBE ref that isn't an exact release tag. A file that doesn't parse, a non-string `uses`, or a value it can't find on a source line fails. A weekly `pins-weekly.yml` re-runs `--resolve`.
  - `--resolve` peels each pin's comment tag upstream and requires it to equal the pinned commit, so a wrong comment fails.
  - `tests/pins.sh` has its fixtures; `tests/mutate-pins.sh` has 8 mutants.

### Changed

- **`docker-release.yml`: the "pushed manifest is NOT the tested one" error now names the third cause,** "the build context/workspace changed between builds" (FB CE-2026-12-01-02 (2)). FB's api build context grew from 3.47 MB to 1.86 GB between the two builds, because scan@v0.4.1 (v0.13.2) cached Trivy in the workspace. The old text named only "base moved or a cache miss". scan@v0.5.3 (v0.13.3+) caches in `runner.temp`. Text only; no behavior change.

### Fixed

- **`docker-release.yml`: the arm64 image is signed and attested only when it is not the index** (PROOF 🟡 on #33). With provenance off the push is a bare manifest, so `image_digest_arm64` equals `image_digest`, which "Sign image" / "Attest SBOM" already covered; signing it again re-pushed the same `.sig`/`.att` tag, which an immutable repository refuses. "Sign the arm64 image" and "Attest SBOM on the arm64 image" now add `&& steps.pushed_manifest.outputs.manifest != steps.push.outputs.digest` to their `if`, in both jobs. The default (provenance on) is unchanged: the child differs from the index and is signed in its own right.
  - **Tests:** `tests/arm64-digest.py` A4 requires exactly the index's `if` plus that guard (mutants M21–M24: dropped, inverted, compared to the tested manifest, ORed in), and pins the index's own "Sign image" / "Attest SBOM" `if` to its literal, so the guard can never reach the only signature a bare-manifest release gets (M25 is PROOF's Y3 on #35: the guard on both index and child, which signs nothing; M26, M27). The new test.yml job `child-sign-guard` evaluates the guard on a real runner for a child equal to and different from the index (skipped / ran), and A6 holds its probe's `if` equal to docker-release's (mutants T1–T3).

### Added

- **`verify-signatures.yml`: the signer map takes an optional per-image `repository`, the SOURCE repository the image must have been built from** (FB finding, fitbooks-io/mcp#20). Before this, the gate pinned only the certificate identity. For SBE's images that identity is the shared `docker-release.yml@<tag>`, the same for every repository that calls the tag, so an image built and signed in the wrong repository passed. Now `"repository": "<owner>/<repo>"` is passed as cosign's `--certificate-github-workflow-repository` to **both** `verify` and `verify-attestation`, compared exactly. Additive: an entry without it verifies exactly as before, plus a `::warning` naming the image. GitHub's issuer only. A malformed or empty value, or any key besides `issuer`/`identities`/`repository`, fails before any credential.
  - **READ** (cosign v3.1.4, `pkg/cosign/verify.go`): the flag sets `CheckOpts.CertGithubWorkflowRepository`. On the legacy layout this gate uses, `CheckCertificatePolicy` → `validateCertExtensions` requires the certificate's extension `1.3.6.1.4.1.57264.1.5` to equal it by plain string `!=`, and an empty flag checks nothing.
  - **MEASURED** (test.yml `sign-arm64`, a real Fulcio certificate from security-actions sign/attest): this run's repository passes on the signature and the attestation; another repository fails on both; the owner upper-cased fails.
  - **Tests:** `tests/verify-signatures.sh` adds 11 cases (unset warns once per image and sends no flag; the right repo passes with the flag on both calls; the wrong repo fails on the signature, and on the attestation alone; a URL, no owner, empty, a non-string, a non-GitHub issuer, an extra key and a misspelt key are refused). `tests/mutate-verify-signatures.sh` adds R1–R5, and F6 now has to catch an extra key beside valid ones: 21/21 killed.

- **`image-mirror.yml`: `trivyignore`, a checked waiver for a third-party CVE no upstream release fixes yet** (ruling (b) step 2, ORCA 2026-12-03).
  - The input is the **content** of a Trivy YAML ignore file for that one image. It is written from `env:` to the empty workspace, and passed to **security-actions `scan@v0.7.0`**, which checks every entry (`{id, statement, expired_at}`, an exact id, not lapsed) and refuses anything else. **The mirror caps a waiver at 30 days** (the waiver ruling), checked in the write step before the scan; the scan's own ceiling is 90 (PROOF on #34). `tests/mirror-waiver-cap.py` runs that step's own bytes: +30 days passes, +31 fails, quoted dates too, every entry checked, a non-date or a missing list fails closed; 9/9 mutants caught.
  - The scan runs as **`artifact-origin: third_party`, a literal in this workflow**. No `workflow_call` input forwards it, so a caller can never relax the `built` rule (no waiver for a CVE with a fixed version) for an image SBE builds.
  - **`tests/mirror-origin.py`** (gated in `test.yml`): a literal origin, `third_party` only in image-mirror, no input named like it, and the file written from `env`. Four mutants each fail it.

- **`docker-release.yml`: an `image_digest_arm64` output**, the pushed linux/arm64 image **manifest** digest (ORCA, 2026-12-03; for `tf-aws-lambda-scheduled`, since Lambda refuses an image index).
  - `image_digest` is unchanged: it is still the index digest, signed and attested as before.
  - **The arm64 manifest is signed and SBOM-attested too** (new steps "Sign the arm64 image" and "Attest SBOM on the arm64 image", in both jobs, under the same `sign` / `sbom` switches, before the release tag). A deploy gate verifies the digest it deploys (PROOF on #33: verifying the index and deploying the child binds nothing at the consumer).
  - The new value is the manifest the "pushed image is the tested image" step already selects and checks. It is written only after that check, in both the build job and the push job.
  - **Tests:** `tests/arm64-digest.py` checks the wiring (A1–A3), then runs the step body by path against manifests captured from a docker-release-shaped push (B1–B5: index, bare manifest, tested-differs, two arm64 entries, none), and catches 20/20 mutants (one per new step and per wiring property).
  - **End to end, keyless:** test.yml's new `sign-arm64` job pushes the docker-release way to a throwaway registry, runs docker-release's own tested-manifest step and the same sign/attest actions on both digests, then checks them with cosign v3.1.4 exactly as `verify-signatures.yml` does: both pass; a wrong identity, a wrong issuer and an unsigned image fail (`tests/sign-arm64-verify.sh`).

- **`verify-signatures.yml`: a deploy gate on signed, attested, digest-pinned images** (Eric, 2026-11-29; FB CE-2026-11-29-12: "SBE owns it, FB calls it").
  - **Inputs:** a committed signer map (repository → issuer + exact identities, no regexp), the rendered manifests to scan (`paths`), `banned_digests`, and a read-only ECR `role_arn`.
  - **Fails on:** a tag-only or bare image, an unmapped repository, a banned digest, a missing signature, the wrong identity or issuer, a missing CycloneDX attestation, a path matching nothing, and zero images.
  - **Output:** `verified` is `"true"` only on success. A deploy gates on it, because a skipped job counts as a passing check.
  - **cosign** is v3.1.4, pinned by sha256, and the **signature layout is explicit**: `--new-bundle-format=false --experimental-oci11=false`, because SBE signs with cosign v2.5.2's legacy `.sig`/`.att` tags. A GitHub identity's shape is checked before any credential. **Permissions:** `id-token: write` and `contents: read` only.
  - **Tests:** `tests/verify-signatures.sh` (34 cases on the workflow's own step bytes, with a stub cosign that refuses any call not pinned exactly) and `tests/mutate-verify-signatures.sh` (16/16 killed).

### Security

- **image-mirror's `scan`: security-actions `v0.5.3` → `v0.7.0`** (it refuses a `.trivyignore*`, `trivy.yaml` or `trivy-secret.yaml` in the workspace, and pins Trivy's ignore and config files, so only the checked `trivyignore` can suppress).
- **security-actions `v0.4.0` → `v0.4.1`** (all 10 pins: docker-release's `scan`, `sbom`, `sign` ×2, `attest` ×2; image-mirror's `scan`, `sbom`, `sign`, `attest`).
  - **v0.4.1** is security-actions#5: `sign`/`attest` take their inputs through `env:`, and refuse an `image-ref` that isn't `<registry>/<repository>@sha256:<64 hex>` before cosign is installed.
  - **Every call here already passes `<ecr_repository_url>@<digest>`.** image-mirror doesn't check `ecr_repository_url` itself, so v0.4.1's `image-ref` check is now what holds it at the sink.

### Security

- **Caller inputs could run shell in the credentialed jobs** (PROOF, corp `1a99223`).
  - **The defect:** `image_tag`, `version_extract_command`, `version_extract_pattern`, `test_config` (docker-release) and `image_tag` and `ecr_repository_url` (docker-promote) were pasted into `run:` with `${{ }}`. So a valid-looking tag such as `v1$(…)` ran in the job that holds the push role.
  - **Who was exposed:** docker-promote's callers pass a free-text `workflow_dispatch` `image_tag` (the CSI `promote.yml`s).
  - **Fixed:**
    - every value in every workflow here now reaches its script through `env:`, quoted;
    - `image_tag` is held to Docker's tag grammar (`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`) in a first step, before any credentialed step, and so is the resolved tag.
    - `ecr_repository_url` is held to the ECR shape there too (`<12 digits>.dkr.ecr.<region>.amazonaws.com/<name>`). It reaches security-actions' `sign`/`attest`, which still paste their `image-ref` into `run:` (fixed separately). Every known caller's URL fits: 6 CSI and 6 MTG workflows, checked.
  - **Guards:**
    - **`tests/no-expr-in-run.py`** fails on **any** expression inside `run:` (on `main` @ `0652165`: 16);
    - **`tests/input-injection.sh`** feeds payloads to the steps' own bytes, with the old step as a control that executes them.
  - **⚠️ Behaviour change:** `version_extract_command` is now split into argv words inside the image, and **shell quoting in it is no longer honoured**. All known callers (`python3 --version`, `go version`, `cat /etc/system-release`) are plain words.

### Added

- **`docker-release.yml`: `verify_command` and `verify_artifact` inputs.** The caller's own check
  on the built image, run after the structure tests and before the scan and any push, with
  `IMAGE` set to the loaded image. It runs inside this workflow, on PR builds too, so a check that
  needs the image (an MCP engine's `tools/list`, for `mcp-engine-qbo-intuit`) runs on the
  tested image. **It runs in its own job, `verify`, which never holds a credential:** no
  `id-token` permission, no AWS step, no registry login, and no persisted checkout token. The
  image reaches it as a `docker save` file, checked against the build job's sha256 and image
  id. *(An earlier revision ran it in the build job with `env -u`. PROOF showed the child read
  the session from its parent's `/proc/<pid>/environ`, so stripping hid nothing.)* The command
  reaches bash through `env`, never through `${{ }}`. With `verify_command` set, the push
  moves to a third job, `push`, after `verify`. Callers without it keep the single job,
  unchanged.
- **`docker-release.yml`: the pushed image must be the tested image.** The push is a second
  build, and it equals the tested one only on a full cache hit with an unmoved base. A new step
  between the push and signing compares the pushed `linux/arm64` manifest digest with the
  tested build's. On a mismatch it fails, and **nothing is signed**. *(This step runs on every
  `push: true` call, not only verify callers: a release whose second build differs now fails
  instead of shipping bytes nothing scanned.)*
- **`docker-release.yml`: `image_digest` output** (and a job-summary line `<repo>@<digest>`). The
  digest was already signed and attested, but no caller could read it. A host that runs images by
  digest (ADR-0051's pairing statement) needs it.

### Fixed

- **`cert-issue.yml`: certbot couldn't write its default paths on a GitHub-hosted runner.**
  `certbot certonly` defaults to `/etc/letsencrypt`, `/var/lib/letsencrypt`,
  `/var/log/letsencrypt` — all root-owned, and the runner user isn't root. First real dispatch of
  this workflow failed immediately: `[Errno 13] Permission denied: '/var/log/letsencrypt'`. Fixed
  with `--config-dir`/`--work-dir`/`--logs-dir` pointed at a `mktemp -d` instead of `sudo` — the
  DNS-01 challenge's AWS credentials live in this step's environment, and a bare `sudo` resets
  that environment by default, which would have traded one failure for a harder-to-diagnose one.
  *(Found by SBE INFRA on fitbooks-io's first real dispatch, staging.)*
- **`cert-issue.yml`: scratch space moved from `mktemp -d` to `$RUNNER_TEMP`.** Both are writable;
  they are not the same guarantee. `RUNNER_TEMP` is the platform's per-job scratch and is cleaned
  between jobs, while `/tmp` is writable by accident of the host and — on a self-hosted runner —
  persists across jobs and is shared. This step writes a TLS private key. It is also the convention
  every other SBE workflow already used, so this was the only file deviating from it.

### Changed

- Pin all four `security-actions` composite actions to **`@v0.4.0`**. They live in a single
  repo with a single tag series, but were pinned at two different versions — `scan@v0.3.0`
  while `sbom`/`sign`/`attest` sat at `@v0.1.0`, i.e. two tag generations behind. `scan@v0.4.0`
  also brings the vendor `trivy-action` (arch resolution + vulnerability-DB caching).

### Added

- **`image-mirror.yml`** — mirror a third-party image into ECR with the same security gamut as
  `docker-release.yml` (scan → SBOM → sign → attest), minus the build. Uses **`crane copy`** so
  the full multi-arch manifest list is preserved (`docker pull`/`push` would silently publish a
  single-arch image); scans the **upstream** image *before* copying so a failing image never
  reaches the registry; preserves the upstream tag by default.

---

## [v0.9.6] - 2026-06-22

### Added

- `docker-release.yml`: optional `base_image_role_arn` input — when set, authenticates to a second ECR registry (e.g. a shared SBE account) before the build so Docker can pull cross-account base images. Primary credentials are restored after the base-image login so push still targets the primary registry.

---

## [v0.9.5] - 2026-06-09

### Changed

- Bumped all actions to Node.js 24 compatible versions (`actions/checkout@v6`, `aws-actions/configure-aws-credentials@v6`, `docker/build-push-action@v7`, `docker/setup-buildx-action@v4`, `release-drafter/release-drafter@v6`)

---

## [v0.9.4] - prior to documentation pass

### Added

- `docker-deploy.yml` — new reusable workflow: writes image tag to SSM Parameter Store and restarts a systemd service on the target EC2 instance via SSM Send-Command

---

## [v0.9.3] - prior to documentation pass

### Changed

- Bumped `security-actions/scan` pin to `v0.3.0`, which replaced the Trivy GitHub Action with a direct Trivy binary install for improved ARM64 compatibility

---

## [v0.9.2] - prior to documentation pass

### Changed

- Removed `security-events: write` and `actions: read` permissions from `docker-release.yml` — SARIF upload to the GitHub Security tab is deferred until code scanning is enabled per-repo; uploading SARIF to repos without code scanning enabled causes workflow failures

---

## [v0.9.1] - prior to documentation pass

### Fixed

- Added `actions: read` permission to `docker-release.yml` — required by `codeql-action/upload-sarif` to fetch workflow-run metadata internally

---

## [v0.9.0] - prior to documentation pass

### Added

- Wired supply-chain controls via `sbe-devops/security-actions` composite actions at `v0.1.0`
- `trivy_scan` input: opt-in Trivy vulnerability scan via `security-actions/scan`
- `sbom` input: opt-in CycloneDX SBOM generation via `security-actions/sbom`
- `sign` input: opt-in Cosign keyless image signing via `security-actions/sign`
- SBOM attestation step via `security-actions/attest` (runs when `push` and `sbom` are both true)

---

## [v0.8.2] - prior to documentation pass

### Fixed

- Overrode the container entrypoint (`--entrypoint ''`) during runtime version extraction — images using a custom `ENTRYPOINT run` script would otherwise fail the extraction `docker run`

---

## [v0.8.1] - prior to documentation pass

### Fixed

- Upgraded `codeql-action` from v3 to v4
- Guarded SARIF upload step on file existence to prevent failures when Trivy produces no output

---

## [v0.8.0] - prior to documentation pass

### Fixed

- Corrected `trivy-action` pin from `0.30.0` to `v0.36.0` (v0.30.0 returned a 404 on ARM runners)

---

## [v0.7.0] - prior to documentation pass

### Fixed

- Replaced `grep -oP` (PCRE, not available on ARM64) with `grep -oE` for version string extraction; added `|| true` guard for `pipefail` safety

### Added

- `trivy_scan` and `trivy_severity` inputs for opt-in inline Trivy scanning (pre-`security-actions` implementation; superseded in v0.9.0)

---

## [v0.6.1] - prior to documentation pass

### Added

- `version_extract_pattern` input — configurable `grep -oE` regex for extracting non-standard version strings (e.g., Java version output)

---

## [v0.6.0] - prior to documentation pass

### Added

- `version_extract_command` input — runs a command inside the built image and prefixes the extracted runtime semver to the push tag (e.g., `3.11.15-v26.5.0`)

---

## [v0.5.1] - prior to documentation pass

### Fixed

- Replaced `describe-images` verify step with `batch-get-image` in `docker-promote.yml` — supports nested ECR repo paths (e.g., `csi-foo/bar`)

---

## [v0.5.0] - prior to documentation pass

### Fixed

- Fixed ECR repo name extraction to correctly handle nested ECR repository paths (e.g., `csi-amazonlinux/amazonlinux`)

---

## [v0.4.x] - prior to documentation pass

### Fixed

- Corrected container-structure-test download URL — `v2.4.0` returns 404; pinned to `v1.22.1`

### Added

- `docker-promote.yml` — re-tags a versioned immutable image as `latest` in ECR using `ecr batch-get-image` + `put-image`
- `run_tests` and `test_config` inputs — opt-in container structure tests before push; installs `container-structure-test` at build time
- Initial build, test, and push flow with separate build-for-testing and push-to-ECR steps

---

## [v0.1.0] - prior to documentation pass

### Added

- Initial `docker-release.yml` — ARM-native (`linux/arm64`) Docker build and push to ECR via OIDC
