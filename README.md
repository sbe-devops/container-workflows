# container-workflows

Reusable GitHub Actions workflows for SBE container image lifecycle: build / scan / SBOM / sign / attest / promote / deploy. Consumed by every CSI gold image release and every client container build that follows SBE Docker standards. All workflows run on ARM64 (`ubuntu-24.04-arm`) by default, consistent with the Graviton-first policy in `standards/docker.md`.

---

## Workflows

### `docker-release.yml` — Build, scan, test, push, sign

The primary release workflow. Builds a `linux/arm64` image, optionally runs supply-chain controls (Trivy scan, SBOM, Cosign keyless signing, SBOM attestation), optionally runs container structure tests, and pushes to ECR. All supply-chain steps are opt-in via boolean inputs (`trivy_scan`, `sbom`, `sign`).

**Supply-chain controls (opt-in today, required in Phase 2):**

| Step | Input flag | What it does |
|---|---|---|
| Trivy vulnerability scan | `trivy_scan: true` | Scans the locally built image; fails if findings at or above `trivy_severity` | 
| SBOM generation | `sbom: true` | Generates a CycloneDX SBOM via `security-actions/sbom` |
| Cosign keyless signing | `sign: true` | Signs the pushed image digest with Cosign OIDC via `security-actions/sign` |
| SBOM attestation | `sbom: true` (also requires `push: true`) | Attaches the SBOM as a Cosign attestation via `security-actions/attest` |
| Base image verification | `base_verify: true` | Before the build, cosign-verifies every base the Dockerfile pulls as an SBE CSI image (see [Verify the CSI bases](#verify-the-csi-bases-before-building)); fails closed |

Per ADR-0003 and ADR-0011, these controls are currently opt-in. They will be enforced as required (`trivy_scan: true`, `sbom: true`, `sign: true`) on all CSI prod releases in Phase 2 of the SOC2 supply-chain controls implementation.

**Runtime version tagging:**

When `version_extract_command` is set, the workflow runs the command inside the built image and extracts a version string. The final pushed tag becomes `<runtime_version>-<image_tag>` (e.g., `3.11.15-v26.5.0`). The entrypoint is overridden during extraction so it works with images that use a custom `ENTRYPOINT`.

**When to use:**

Use `docker-release.yml` as the release trigger in any image repo. Trigger it on `gh release create` (a GitHub release event). Set `push: false` on PRs for build verification without pushing.

---

### `image-mirror.yml` — Mirror a third-party image into ECR

Copies an already-published upstream image (quay.io, ghcr.io, registry.k8s.io, public.ecr.aws…)
into an SBE ECR registry, running the same security gamut as `docker-release.yml` — **scan →
SBOM → sign → attest** — minus the build.

- **`crane copy`, not `docker pull`/`push`.** A `docker pull` resolves only the runner's
  platform, so re-pushing silently publishes a **single-arch** image and breaks mixed-arch
  clusters. `crane` copies the whole manifest list, with no daemon and no full layer download.
- **Scans the upstream image *before* copying**, so a failing image never reaches the registry.
- **Preserves the upstream tag by default** (`image_tag` overrides).

### `docker-promote.yml` — Promote versioned tag to `latest`

Re-tags an existing immutable image in ECR as `latest` using `ecr batch-get-image` + `put-image`. This is the only mechanism that moves `latest`. `latest` is never auto-updated on release — promotion is an explicit, separate step.

**When to use:**

After validating a release (structure tests passed, smoke-tested in a lower environment), trigger this workflow to advance the `latest` pointer. Per `standards/docker.md`, downstream images that `FROM csi-*/latest` receive the update on their next build.

---

### `docker-deploy.yml` — Deploy an image tag to EC2, and prove it converged

Writes the **desired** image tag to an SSM parameter and waits for the instance to publish **observed** state matching it. CI executes nothing on the box.

**When to use:**

EC2-hosted services on the `tf-aws-ec2-docker` pattern. Requires the module at **`>= v0.4.0`** with `ssm_running_image_param` set and `converge_interval_seconds > 0` — without the timer nothing publishes observed state and every deploy times out, correctly, because nothing has been proven.

> ### ⚠️ This workflow does NOT hold `ssm:SendCommand`, and must not
> The deploy role needs exactly two actions: `ssm:PutParameter` on the desired-tag parameter and `ssm:GetParameter` on the observed-state parameter.
>
> A deploy role holding `SendCommand` on `AWS-RunShellScript` holds **arbitrary root** on the instance, which inherits the instance profile and can read the whole `/<service>/*` parameter tree — including parameters the deploy role itself cannot read. That is a four-step escalation whose last three steps are automatic, reachable by anything able to trigger this workflow. See ADR-0037.
>
> **This section previously documented the opposite** — Send-Command, instance lookup by EC2 tag, and fire-and-forget with *"the workflow does not wait for completion."* All three were removed in **v0.11.0** and the description was not updated with them. If you built a caller from that text, your IAM is wider than it needs to be and your inputs no longer exist.

---

### `cert-issue.yml` — Issue a TLS certificate in CI, store it in S3, prove it is served

Runs certbot with **DNS-01 via Route53**, publishes `fullchain.pem` and `privkey.pem` to an engagement's certificate bucket, then waits until the instance reports it is **serving that exact certificate**.

**When to use:**

Any `tf-aws-ec2-docker` service that terminates TLS. Implements ADR-0038: the host gets no certbot, no scheduler, no Route53 permissions and no `/etc/letsencrypt` — it fetches from S3 at unit start and nothing else. Call it **monthly** against a 90-day certificate, so a missed month leaves 60 days of headroom and it degrades gradually rather than cliff-edging.

> ### It observes a restart; it does not cause one
> CD holds `s3:PutObject` and `ssm:GetParameter` and nothing else — **no `SendCommand`**, for the reason in `docker-deploy.yml` above.
>
> Something **module-side** must notice the new object and restart the unit; `ExecStartPre` then re-fetches. This workflow waits for the **served fingerprint** to change, so it is correct whichever trigger the module uses.
>
> **Liveness is not proof.** A container that fell back to the §3a cached certificate *came up* — so asserting "the unit started" would pass while the server serves a stale certificate. Only the served fingerprint distinguishes them, which is why this workflow reads `tls_fingerprint` from observed state rather than checking health.

**Rate limits matter here.** Let's Encrypt allows 5 duplicate certificates per week per exact name set. Use `staging: true` for first runs and debugging, and **do not re-run on a timeout** — the certificate is already published; the failure is in the restart path.

---

### `verify-signatures.yml` — Gate a deploy on signed, attested, digest-pinned images

Reads the caller's **rendered manifests** and a committed **signer map**, then fails unless every image is:
- **pinned by digest** (an `image:` by tag, or a bare name, fails);
- **mapped** (its repository is a key in the signer map);
- **not banned** (`banned_digests`);
- **signed AND CycloneDX-attested** by one of the map's **exact** identities, from the map's issuer (`cosign verify` and `cosign verify-attestation --type cyclonedx`, `--certificate-identity`, never `-regexp`);
- **built from the map's source repository**, when the entry names one (`--certificate-github-workflow-repository`, on both checks). An entry without one verifies as before, with a warning.

**Zero images found fails.** Every failure is reported before the job fails. cosign v3.1.4 is pinned by version and by sha256.

### `release-drafter.yml` — Release notes automation

Automatically drafts release notes from merged pull request titles, grouped by PR label. Triggers on push to `main` and on PR open/sync. See `.github/release-drafter.yml` for label-to-category mapping. Do not call this workflow directly — it runs on its own triggers.

---

## Usage

Pin to a release tag in every caller. Never use `@main`.

### Build and push a container image

```yaml
name: Release

on:
  release:
    types: [published]

jobs:
  build:
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/docker-release.yml@v0.9.10
    with:
      ecr_repository_url: "123456789012.dkr.ecr.us-east-1.amazonaws.com/my-app"
      role_arn: "arn:aws:iam::123456789012:role/github-actions-ecr-push"
      image_tag: ${{ github.event.release.tag_name }}
      run_tests: true
      trivy_scan: true
      sbom: true
      sign: true
```

### Build with cross-account base image (client repos using SBE CSI)

Client repos that build `FROM` a CSI base image hosted in the SBE account use `base_image_role_arn` to authenticate to the SBE registry before the build. The primary `role_arn` still handles push to the client's own ECR.

```yaml
jobs:
  build:
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/docker-release.yml@v0.9.10
    with:
      ecr_repository_url: "111122223333.dkr.ecr.us-east-1.amazonaws.com/my-client-app"
      role_arn: "arn:aws:iam::111122223333:role/my-app-ecr-push"
      base_image_role_arn: "arn:aws:iam::112401921630:role/sbe-csi-reader"
      image_tag: ${{ github.event.release.tag_name }}
      trivy_scan: true
      sbom: true
```

The `sbe-csi-reader` role ARN is stored as a GitHub Actions variable `SBE_CSI_READER_ROLE_ARN` in each consumer org. The role is managed in `sbe-devops/infra` and trusts each registered consumer org via OIDC sub claim.

### Verify the CSI bases before building

`base_verify: true` checks every base image it can read from the Dockerfile before anything is built from it, so a base it catches never runs a `RUN` step. (One it misses is still caught by the boundary below, but only after the build: by then its `RUN` steps have run on the runner, though nothing is signed, tagged or released.) It covers each `FROM`, and each `COPY --from=` / `RUN --mount=…,from=` that names an image rather than an earlier stage. ARGs are resolved the way BuildKit resolves them for `FROM`: global ARGs only, with `build_args` overriding their defaults. Each base must be:

- **pinned by digest** (`…@sha256:<64 hex>`; a tag beside the digest is ignored, as it is by the pull);
- **an SBE CSI image:** the registry path's segment right before the image name is `csi-amazonlinux`, `csi-golang` or `csi-python`. A pull-through-cache prefix in front of it is fine (`…/<prefix>/csi-golang/golang1-26`);
- **signed keylessly by SBE's `docker-release.yml` at a release tag** (identity `^https://github\.com/sbe-devops/container-workflows/\.github/workflows/docker-release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$`, issuer `https://token.actions.githubusercontent.com`);
- **built from the CSI repository its path names**, compared exactly by cosign (`--certificate-github-workflow-repository`): `…/csi-golang/…` must come from `sbe-devops/csi-golang`. Every CSI image is signed by the same `docker-release` identity, so the identity alone doesn't say which repository built it.

It fails closed. The job fails on an unpinned or unsigned base, on a base outside those three repositories, on an ARG with no value, on a `# syntax=` line or a `BUILDKIT_SYNTAX` build arg (each would pull a frontend image that no one verifies), and on a Dockerfile with no `FROM`. The walker reads only shapes it reads exactly as BuildKit does, and fails on any other: a heredoc must be its own word (`<<EOF`, `<<-EOF`, `<<"EOF"`) on a `RUN`, `COPY` or `ADD` line with no other quoting; a `--mount` or `--from` value must be unquoted (keys and flag names are matched case-insensitively, as BuildKit does). Stages and `scratch` are skipped.

**That reading of the Dockerfile is the early check, not the boundary.** After every build (the test build, and each push build, which pulls again), a step reads BuildKit's own record of what it pulled: the `materials` in the build's provenance, which buildx puts in its metadata whatever the attestation setting, so nothing pushed or attested changes. Every image there must be a digest that cosign verified before the build. An image the walker missed (a Dockerfile shape nobody has written a test for) fails the job there, before anything is signed, tagged or released. Missing or unrecognized provenance fails too. Every base the final image depends on must also BE in that record (the reverse check), so a missing or partial record fails rather than reading as "nothing pulled"; a base only in a stage the final image never uses isn't pulled by BuildKit and isn't required. **Not covered:** non-image materials, i.e. `ADD` of a URL or a git repository, and a git build context. They are listed in the log and not checked.

cosign reads the signatures through the build's registry logins, so the role that pulls the bases (`base_image_role_arn`) must also be able to read the `sha256-<digest>.sig` tags next to them.

```yaml
    with:
      base_image_role_arn: ${{ vars.SBE_CSI_READER_ROLE_ARN }}
      base_verify: true
```

### Build with a private library checked out from source

When a dependency isn't published to a package index and must be installed from a private repo, use `extra_repo` to check it out into the build context before the Docker build. The checked-out directory is available to `COPY` in the Dockerfile.

For private `extra_repo`s, pass GitHub App credentials and the workflow mints a short-lived installation token in-job. The token never crosses a job boundary, which avoids the GitHub Actions masking-strip issue (`Skip output 'X' since it may contain secret`) that breaks the "mint in a `setup` job, pass via outputs" pattern.

The App must be installed on the org that owns `extra_repo` and granted `contents: read`.

```yaml
jobs:
  build:
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/docker-release.yml@v0.9.10
    with:
      ecr_repository_url: "111122223333.dkr.ecr.us-east-1.amazonaws.com/my-app"
      role_arn: "arn:aws:iam::111122223333:role/my-app-ecr-push"
      base_image_role_arn: "arn:aws:iam::112401921630:role/sbe-csi-reader"
      image_tag: ${{ github.event.release.tag_name }}
      trivy_scan: true
      extra_repo: my-org/my-lib
      extra_repo_ref: v0.1.0
      extra_repo_path: my-lib
      extra_repo_app_client_id: ${{ vars.MY_GH_APP_CLIENT_ID }}
    secrets:
      extra_repo_app_private_key: ${{ secrets.MY_GH_APP_PRIVATE_KEY }}
```

No `setup` job, no `needs:`, no token plumbing. The reusable workflow detects a non-empty `extra_repo_app_client_id` and mints the token before the `extra_repo` checkout step.

For public `extra_repo`s, omit the App inputs and the checkout falls back to the workflow's `GITHUB_TOKEN`.

In the Dockerfile, copy the checked-out directory before installing dependencies:

```dockerfile
ARG BASE_IMAGE
FROM ${BASE_IMAGE}
COPY requirements.txt /tmp/requirements.txt
COPY my-lib /tmp/my-lib
RUN pip3 install --no-cache-dir -r /tmp/requirements.txt && rm /tmp/requirements.txt
```

In `requirements.txt`, reference the local path:

```
my-lib @ file:///tmp/my-lib
```

### Mirror a third-party image into ECR

```yaml
jobs:
  mirror:
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/image-mirror.yml@v0.10.0
    with:
      source_image: quay.io/jetstack/cert-manager-controller:v1.16.2
      ecr_repository_url: 112401921630.dkr.ecr.us-east-1.amazonaws.com/jetstack/cert-manager-controller
      role_arn: arn:aws:iam::112401921630:role/eks-image-mirror-ecr-push
      trivy_severity: HIGH,CRITICAL
      sbom: true
      sign: true
```

The destination path is the upstream path **with the registry host dropped** — the SBE
convention (registries churn, the path is stable). Set `push: false` on PRs to scan without
copying.

### Gate a deploy on verified signatures

```yaml
jobs:
  verify:
    # 🔴 NO `if:` HERE. A skipped job counts as a PASSING required check.
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/verify-signatures.yml@vX.Y.Z
    with:
      signer_map: .sbe/signers.json          # committed, reviewed like code
      paths: |
        rendered/**/*.yaml
      banned_digests: |
        sha256:<64 hex>                     # optional
      role_arn: arn:aws:iam::<account>:role/<read-only-ecr-role>

  deploy:
    needs: verify
    # Gate on the OUTPUT, not just on `needs`: it is "true" only when every image verified, and
    # empty when verify failed or was skipped.
    if: needs.verify.outputs.verified == 'true'
    ...
```

**The signer map** (`signer_map`): image repository (no tag, no digest) → issuer and exact identities. Any listed identity may have signed. List each signing workflow at each release tag you accept. Under GitHub's issuer an identity must have the exact form `https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@refs/tags/<tag>` (or `@refs/heads/<branch>`): anything else fails before any credential.

**The source repository** (`"repository": "<owner>/<repo>"`, optional, GitHub's issuer only). **Set it.** SBE's images are signed by a shared reusable workflow, so the identity is `…/container-workflows/.github/workflows/docker-release.yml@refs/tags/<tag>` **for every repository that calls that tag**. The identity alone can't tell `sbe-devops/mcp-gateway`'s build from any other caller's (fitbooks-io/mcp#20). `repository` is the certificate's GitHub Workflow Repository field: the `repository` claim of the token that signed, which in a reusable workflow is the **caller**. It is compared **exactly**, so spell the owner and the name as GitHub does (case included). It holds the signature's certificate and the attestation's alike.

```json
{
  "<account>.dkr.ecr.us-east-1.amazonaws.com/mcp-gateway": {
    "issuer": "https://token.actions.githubusercontent.com",
    "identities": ["https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/tags/v0.13.2"],
    "repository": "sbe-devops/mcp-gateway"
  }
}
```

Each entry is exactly `{issuer, identities}` or `{issuer, identities, repository}`. Any other key fails before any credential (a misspelt `repositroy` would otherwise read as a binding that isn't there).

**Signature layout:** SBE's images are signed by cosign **v2.5.2**, which stores signatures and attestations as the legacy `sha256-<digest>.sig` / `.att` tags. The gate verifies with cosign v3.1.4 and passes **`--new-bundle-format=false --experimental-oci11=false`** explicitly, rather than relying on v3's fallback from its bundle default. When SBE's signer moves to Sigstore bundles, these flags change in the same release.

```json
{
  "112401921630.dkr.ecr.us-east-1.amazonaws.com/csi-golang/golang1-26": {
    "issuer": "https://token.actions.githubusercontent.com",
    "identities": [
      "https://github.com/sbe-devops/container-workflows/.github/workflows/docker-release.yml@refs/tags/v0.13.2"
    ]
  }
}
```

**Trust** (the `role_arn` role, read-only ECR: `ecr:GetAuthorizationToken`, `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` on the images' repositories). The OIDC token this job presents carries:

| claim | value |
|---|---|
| `aud` | `sts.amazonaws.com` |
| `job_workflow_ref` | `sbe-devops/container-workflows/.github/workflows/verify-signatures.yml@refs/tags/vX.Y.Z` |
| `sub` | the CALLER's subject (`repo:<org>/<repo>:...`, per the caller's event and environment) |

Pin the trust to **both** the caller's `sub` and this `job_workflow_ref` at a release tag (`StringEquals`, not `StringLike`), so only this workflow, at a tag you reviewed, from your repository, can assume it.

### Promote versioned tag to `latest`

```yaml
name: Promote

on:
  workflow_dispatch:
    inputs:
      image_tag:
        description: Tag to promote to latest
        required: true

jobs:
  promote:
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/docker-promote.yml@v0.9.10
    with:
      ecr_repository_url: "123456789012.dkr.ecr.us-east-1.amazonaws.com/my-app"
      role_arn: "arn:aws:iam::123456789012:role/github-actions-ecr-push"
      image_tag: ${{ inputs.image_tag }}
```

### Deploy image to EC2 via SSM

```yaml
name: Deploy

on:
  workflow_dispatch:
    inputs:
      image_tag:
        description: Image tag to deploy
        required: true

jobs:
  deploy:
    permissions:
      id-token: write
      contents: read
    uses: sbe-devops/container-workflows/.github/workflows/docker-deploy.yml@v0.9.10
    with:
      role_arn: "arn:aws:iam::123456789012:role/github-actions-deploy"
      ssm_image_tag_param: "/my-project/my-service/image-tag"
      image_tag: ${{ inputs.image_tag }}
      ec2_instance_tag_key: "Project"
      ec2_instance_tag_value: "my-project"
      service_name: "my-service"
```

---

## Inputs

### `docker-release.yml`

| Input | Type | Required | Default | Description |
|---|---|:---:|---|---|
| `ecr_repository_url` | string | yes | — | Full ECR repository URL (e.g. `123456789012.dkr.ecr.us-east-1.amazonaws.com/my-image`) |
| `role_arn` | string | yes | — | IAM role ARN to assume for ECR authentication (OIDC) |
| `image_tag` | string | yes | — | Release tag (e.g. `v26.5.0`). Combined with runtime version when `version_extract_command` is set |
| `push` | boolean | no | `true` | Push image to ECR after build. Set `false` for PR build verification |
| `run_tests` | boolean | no | `false` | Run container structure tests before push |
| `test_config` | string | no | `tests/structure-test.yaml` | Path to container-structure-test config file |
| `version_extract_command` | string | no | `""` | Command to run inside the built image to extract the runtime version (e.g. `python3 --version`). When set, the pushed tag becomes `<version>-<image_tag>` |
| `version_extract_pattern` | string | no | `[0-9]+\.[0-9]+\.[0-9]+` | Regex passed to `grep -oE` to extract the version string from `version_extract_command` output |
| `trivy_scan` | boolean | no | `false` | Run Trivy vulnerability scan after build. Fails on findings at or above `trivy_severity` |
| `trivy_severity` | string | no | `HIGH,CRITICAL` | Comma-separated severity levels that fail the build |
| `sbom` | boolean | no | `false` | Generate a CycloneDX SBOM and attach it as a Cosign attestation after push |
| `sign` | boolean | no | `false` | Keyless sign the image with Cosign after push |
| `dockerfile` | string | no | `Dockerfile` | Path to the Dockerfile |
| `build_context` | string | no | `.` | Docker build context path |
| `build_args` | string | no | `""` | Build arguments, one per line (`KEY=VALUE`) |
| `aws_region` | string | no | `us-east-1` | AWS region for ECR |
| `base_image_role_arn` | string | no | `""` | Optional IAM role ARN in a second account to assume before build for cross-account base image pulls. When set, Docker is logged into that ECR registry before the primary registry auth — enabling `FROM` references to images in a different account (e.g. `sbe-csi-reader` for client repos pulling from the SBE shared registry). |
| `extra_repo` | string | no | `""` | Optional additional repo to check out into the build context before the Docker build (`owner/repo` format). Use when a dependency must be installed from source (e.g. a private library not on PyPI). See `extra_repo_ref`, `extra_repo_path`, and `extra_repo_token`. |
| `extra_repo_ref` | string | no | `""` | Ref (tag, branch, or SHA) to check out for `extra_repo`. Defaults to the repo's default branch when not set. |
| `extra_repo_path` | string | no | `"extra-repo"` | Path within the workspace to check out `extra_repo` into. Defaults to `extra-repo`. This directory is included in the Docker build context, so `COPY extra_repo_path /dest` works in the Dockerfile. |
| `extra_repo_app_client_id` | string | no | `""` | GitHub App client ID used to mint a short-lived installation token for the `extra_repo` checkout. Pass the public client ID via a repo/org variable (e.g. `vars.MY_APP_CLIENT_ID`). Pair with `extra_repo_app_private_key` in the `secrets:` block. Omit for public `extra_repo`s — checkout falls back to the workflow's `GITHUB_TOKEN`. |
| `extra_repo_app_private_key` | secret | no | — | GitHub App private key for the App identified by `extra_repo_app_client_id`. Must be passed via the `secrets:` block. The token is minted inside the build job (same job that uses it) — this avoids the `Skip output 'X' since it may contain secret` masking strip that breaks cross-job token passing. |
| `verify_command` | string | no | `""` | Shell command run in the caller's workspace after the image is built, loaded and structure-tested, and **before** the scan and any push. `IMAGE` holds the loaded image's local ref. Non-zero fails the run, so nothing is pushed. Runs on PR builds too. **Runs in a separate `verify` job that never holds a credential** (no `id-token`, no AWS step, no registry login, no persisted token); the image arrives as a checksummed `docker save` file. With it set, the push runs in a third job that rebuilds and must match the tested manifest. For checks that must run the image and that a structure test can't express (e.g. an MCP engine's `tools/list`). |
| `verify_artifact` | string | no | `""` | A file `verify_command` writes, uploaded as artifact `verify-<image_tag>` (30 days). Missing or empty after a successful `verify_command` fails the job. |
| `base_verify` | boolean | no | `false` | Before the build, cosign-verify every base image as an SBE CSI image: pinned by digest, signed by SBE's `docker-release.yml` at a release tag, built from the CSI repository its path names. Fails closed. See [Verify the CSI bases](#verify-the-csi-bases-before-building). |

### `image-mirror.yml`

| Input | Required | Default | Description |
|---|---|---|---|
| `source_image` | yes | — | Full upstream ref incl. tag (e.g. `quay.io/jetstack/cert-manager-controller:v1.16.2`) |
| `ecr_repository_url` | yes | — | Destination ECR repository URL |
| `role_arn` | yes | — | IAM role to assume for ECR (OIDC) |
| `image_tag` | no | *(upstream tag)* | Destination tag override |
| `push` | no | `true` | Copy after scanning; `false` = scan only |
| `trivy_scan` | no | `true` | Scan the upstream image before copying |
| `trivy_severity` | no | `HIGH,CRITICAL` | Severities that fail the mirror |
| `trivyignore` | no | `""` | The **content** of a Trivy YAML ignore file for this image only: a waiver for a CVE no upstream release fixes yet. Each entry is exactly `{id, statement, expired_at}` and expires **at most 30 days out** (checked in this workflow before the scan: the waiver ruling's cap, tighter than the scan's own 90), and every entry is checked by security-actions' scan, which runs here as `artifact-origin: third_party` (fixed, never an input). |
| `sbom` / `sign` | no | `false` | SBOM attestation / keyless Cosign signature |
| `crane_version` | no | `v0.20.6` | Pinned go-containerregistry release |
| `aws_region` | no | `us-east-1` | ECR region |

### `docker-promote.yml`

| Input | Type | Required | Default | Description |
|---|---|:---:|---|---|
| `ecr_repository_url` | string | yes | — | Full ECR repository URL |
| `role_arn` | string | yes | — | IAM role ARN to assume for ECR operations (OIDC) |
| `image_tag` | string | yes | — | Version tag to promote to `latest` (e.g. `v1.1.0`) |
| `aws_region` | string | no | `us-east-1` | AWS region for ECR |

### `docker-deploy.yml`

| Input | Type | Required | Default | Description |
|---|---|:---:|---|---|
| `role_arn` | string | yes | — | IAM role ARN to assume for deployment (OIDC) |
| `aws_region` | string | no | `us-east-1` | AWS region |
| `ssm_image_tag_param` | string | yes | — | SSM parameter holding the **desired** image tag |
| `ssm_running_image_param` | string | yes | — | Parameter the instance publishes **observed** state to. Module output: `running_image_param` |
| `image_tag` | string | yes | — | Tag to deploy. Must be the tag **actually pushed** — pass `needs.build.outputs.image_tag`, not the raw release tag |
| `poll_timeout_seconds` | number | no | `300` | Must exceed `converge_interval_seconds` + image pull + container start |
| `poll_interval_seconds` | number | no | `10` | Seconds between reads of the observed-state parameter |

`ec2_instance_tag_key`, `ec2_instance_tag_value` and `service_name` were **removed in v0.11.0** — there is no instance lookup any more, which also removes the whole class of "the deploy targeted the wrong box, or nothing" tag-filter bugs.

---

## Outputs

### `image-mirror.yml`

| Output | Description |
|---|---|
| `image_ref` | The mirrored reference (`repository:tag`) |
| `digest` | Digest of the mirrored image (the manifest-list digest) |

### `docker-release.yml`

| Output | Description |
|---|---|
| `image_tag` | The final image tag pushed to ECR. If `version_extract_command` was set, this is `<runtime_version>-<image_tag>` (e.g. `3.11.15-v26.5.0`). Otherwise it is the raw `image_tag` input. |
| `image_digest` | The pushed image's digest (`sha256:…`), the one that was signed and attested. Empty when `push: false`. Also written to the job summary as `<repo>@<digest>`. Read it here to run or pin the image **by digest, never by tag**. With provenance on (the default) it is an **image index**: the linux/arm64 manifest plus an attestation manifest. |
| `image_digest_arm64` | The pushed **linux/arm64 image manifest**'s digest (`sha256:…`): the single-architecture image inside `image_digest`'s index, the one that was tested, scanned and verified. It is written only after the check that the pushed manifest is the tested one. Empty when `push: false`. **Use it where a runtime refuses an image index, such as AWS Lambda** ("Lambda does not support functions that use multi-architecture container images"). It is **signed and SBOM-attested in its own right**, by the same identity and in the same job as `image_digest` (when `sign` / `sbom` are on), so a deploy gate such as `verify-signatures.yml` verifies **the digest that runs**. Never verify `image_digest` and deploy this: nothing binds the two at the consumer. With provenance off the push is a bare manifest, so this **equals** `image_digest` and is signed and attested once, as that digest. |

---

## Required permissions

The caller must grant all permissions that the reusable workflow's jobs declare. Reusable workflows cannot claim permissions the caller did not grant.

| Workflow | Required permissions | Notes |
|---|---|---|
| `docker-release.yml` | `id-token: write`, `contents: read` | `id-token` required for OIDC AWS credentials; also required for Cosign keyless signing when `sign: true` |
| `docker-promote.yml` | `id-token: write`, `contents: read` | `id-token` required for OIDC AWS credentials |
| `docker-deploy.yml` | `id-token: write`, `contents: read` | `id-token` required for OIDC AWS credentials and SSM commands |

No `security-events: write` is required. SARIF upload to the GitHub Security tab is deferred until code scanning is enabled per-repo (see Limitations).

---

## Compliance posture

| SOC2 Control | Criterion | How this repo addresses it |
|---|---|---|
| CC7.1 | System monitoring — detection of security events | Trivy scan (`trivy_scan: true`) detects CVEs at or above `trivy_severity` and fails the build, preventing vulnerable images from reaching ECR |
| CC7.2 | System performance monitoring and evidence retention | CycloneDX SBOM (`sbom: true`) provides a point-in-time inventory of all packages and dependencies in every released image, attached as a Cosign attestation |
| CC8.1 | Change management — tamper-evident release controls | Cosign keyless signing (`sign: true`) cryptographically binds the image digest to the OIDC identity of the GitHub Actions workflow run; SBOM attestation ties the SBOM to the same digest |
| CC6.7 | Logical and physical access controls — data at rest | ECR encryption at rest is inherited from the ECR repository configuration (managed by `tf-aws-ecr`); this workflow does not configure or override it |

Per ADR-0003, `trivy_scan`, `sbom`, and `sign` will be enforced as required on all CSI production releases in Phase 2.

---

## Versioning

This repo follows [semver](https://semver.org/): `vMAJOR.MINOR.PATCH`. Increment MAJOR on breaking input, output, or permission changes; MINOR on backward-compatible additions; PATCH on bug fixes. The repo remains at `v0.x.x` until proven stable across multiple consumers.

```yaml
uses: sbe-devops/container-workflows/.github/workflows/docker-release.yml@v0.9.10
```

Always pin to a tag — never `@main`. Releases at [sbe-devops/container-workflows/releases](https://github.com/sbe-devops/container-workflows/releases). Cutting procedure and the **fail-forward** rule (never re-release a tag) are documented in [SBE GitHub Actions standards](https://github.com/sbe-devops/standards/blob/main/github-actions.md#versioning).

**Cutting a release** — use `gh release create`, which creates both the tag and the GitHub Release in one step:

```bash
gh release create vX.Y.Z --title "vX.Y.Z" --notes "..."
```

---

## Limitations

- `docker-deploy.yml` sends the SSM command but does not wait for completion. Verify service health via CloudWatch Logs or instance health checks after the workflow finishes.
- SARIF upload to the GitHub Security tab is deferred until code scanning is enabled per-repo. The `security-events: write` permission and Trivy SARIF upload step were removed in v0.9.2 to avoid failing SARIF uploads on repos without code scanning enabled.
- Structure tests (`run_tests: true`) install `container-structure-test` from GitHub Releases at build time. If the release binary URL changes, pin `CST_VERSION` in the workflow. Current pinned version: `v1.22.1`.

---

## References

- [SBE GitHub Actions standards](https://github.com/sbe-devops/standards/blob/main/github-actions.md)
- [SBE Docker standards](https://github.com/sbe-devops/standards/blob/main/docker.md)
- [sbe-devops/security-actions](https://github.com/sbe-devops/security-actions) — composite actions for scan, SBOM, sign, attest
- [ADR-0003 — SOC2 baseline](https://github.com/sbe-devops/decisions/blob/main/0003-soc2-baseline.md)
- [Reusable workflows (GitHub docs)](https://docs.github.com/en/actions/sharing-automations/reusing-workflows)
- [Cosign keyless signing](https://docs.sigstore.dev/signing/overview/)
- [CycloneDX SBOM specification](https://cyclonedx.org/specification/overview/)
- [Trivy vulnerability scanner](https://aquasecurity.github.io/trivy/)
- [Container Structure Tests](https://github.com/GoogleContainerTools/container-structure-test)
