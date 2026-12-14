#!/usr/bin/env python3
"""docker-release.yml: the `image_digest_arm64` output is the TESTED linux/arm64 manifest.

`image_digest` is the pushed digest. With provenance on (buildx's default) it is an image INDEX
holding the linux/arm64 manifest and an attestation manifest. Some runtimes refuse an index (AWS
Lambda: "Lambda does not support functions that use multi-architecture container images"), so
the workflow also outputs the arm64 manifest's own digest, which the "pushed image is the tested
image" step already selects and checks.

Structure:
  A1 the workflow output is exactly build's || push's image_digest_arm64;
  A2 in both `build` and `push`, the job output is exactly steps.pushed_manifest.outputs.manifest,
     the step with that id is "The pushed image is the tested image", and image_digest is unchanged;
  A3 the two jobs' step bodies are identical, and the output is written AFTER the tested check;
  A4 in both jobs, "Sign the arm64 image" and "Attest SBOM on the arm64 image" exist exactly once,
     use the same action@version as the index's "Sign image" / "Attest SBOM", and the index's `if`
     plus exactly ` && <GUARD>` (the child is not the index: a provenance-off push is a bare manifest,
     already signed above, and re-signing it re-pushes a tag an immutable repository refuses);
     and the index's own "Sign image" / "Attest SBOM" `if` is exactly INDEX_IF (no guard there: with
     the guard on both, a bare-manifest release would be signed by nothing; PROOF Y3 on #35),
     take image-ref <repo>@steps.pushed_manifest.outputs.manifest (and the index attest's sbom-file),
     and run after the tested check and before "Tag the release" (the tag still lands last);
  A5 test.yml's `sign-arm64` job runs those four steps with the SAME action@version as docker-release,
     so the end-to-end signing test exercises what releases run;
  A6 test.yml's `child-sign-guard` job evaluates exactly GUARD on a real runner, for a child equal to
     and different from the index, and asserts the step is skipped / runs.
Behaviour: the step body runs, by path, with `docker` stubbed to print a real manifest captured
from a docker-release-shaped push (buildx, linux/arm64, provenance default, push-by-digest):
  B1 index (arm64 + attestation), tested == its arm64 child  -> exit 0, manifest = the child;
  B2 bare manifest (provenance off)                          -> exit 0, manifest = the pushed digest;
  B3 tested != the pushed arm64 manifest                     -> exit 1, NO manifest written;
  B4 an index with two linux/arm64 entries                    -> exit 1, NO manifest written;
  B5 an index with no linux/arm64 entry                       -> exit 1, NO manifest written.
Then each structural property is broken in a copy, and each break must be caught.
The real signing is exercised end to end by test.yml's `sign-arm64` job (keyless, local registry).

Run: python3 tests/arm64-digest.py
"""
import copy
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
TEST_WF = ROOT / ".github" / "workflows" / "test.yml"
WF = ROOT / ".github" / "workflows" / "docker-release.yml"
FX = ROOT / "tests" / "fixtures" / "arm64-digest"
STEP = "The pushed image is the tested image"
WRITE = 'echo "manifest=${child}" >> "$GITHUB_OUTPUT"'
OUT_WF = "${{ jobs.build.outputs.image_digest_arm64 || jobs.push.outputs.image_digest_arm64 }}"
OUT_JOB = "${{ steps.pushed_manifest.outputs.manifest }}"
DIGEST_WF = "${{ jobs.build.outputs.image_digest || jobs.push.outputs.image_digest }}"
DIGEST_JOB = "${{ steps.push.outputs.digest }}"
CHILD_REF = "${{ inputs.ecr_repository_url }}@${{ steps.pushed_manifest.outputs.manifest }}"
GUARD = "steps.pushed_manifest.outputs.manifest != steps.push.outputs.digest"
# The index steps' `if`, verbatim. The guard must never reach these: they are the only signature a
# provenance-off (bare manifest) release gets.
INDEX_IF = {
    ("build", "Sign image"): "(inputs.push && inputs.sign) && inputs.verify_command == ''",
    ("build", "Attest SBOM"): "(inputs.push && inputs.sbom) && inputs.verify_command == ''",
    ("push", "Sign image"): "inputs.push && inputs.sign",
    ("push", "Attest SBOM"): "inputs.push && inputs.sbom",
}
PAIRS = (("Sign image", "Sign the arm64 image"), ("Attest SBOM", "Attest SBOM on the arm64 image"))


def load():
    # PyYAML reads the key `on` as True.
    return yaml.safe_load(WF.read_text())


def call(wf):
    return wf.get(True, wf.get("on"))["workflow_call"]


def step(job, name):
    found = [s for s in job.get("steps") or [] if s.get("name") == name]
    return found[0] if len(found) == 1 else None


def structure(wf):
    """Every structural problem, as text. Empty means A1-A3 hold."""
    problems = []
    outs = call(wf).get("outputs") or {}
    if (outs.get("image_digest_arm64") or {}).get("value") != OUT_WF:
        problems.append(f"A1 workflow output image_digest_arm64 is not {OUT_WF}")
    if (outs.get("image_digest") or {}).get("value") != DIGEST_WF:
        problems.append("A2 workflow output image_digest changed")
    bodies = []
    for name in ("build", "push"):
        job = wf["jobs"][name]
        jo = job.get("outputs") or {}
        if jo.get("image_digest_arm64") != OUT_JOB:
            problems.append(f"A2 {name}.outputs.image_digest_arm64 is not {OUT_JOB}")
        if jo.get("image_digest") != DIGEST_JOB:
            problems.append(f"A2 {name}.outputs.image_digest changed")
        ids = [s for s in job.get("steps") or [] if s.get("id") == "pushed_manifest"]
        st = step(job, STEP)
        if len(ids) != 1 or st is None or ids[0] is not st:
            problems.append(f"A2 {name}: id pushed_manifest is not exactly the step '{STEP}'")
            continue
        run = st.get("run") or ""
        bodies.append(run)
        check = run.find('if [ "$child" != "$TESTED" ]; then')
        close = run.find("\nfi\n", check)
        write = run.find(WRITE)
        if check < 0 or close < 0 or write < 0 or not (check < close < write) or run.count(WRITE) != 1:
            problems.append(f"A3 {name}: the output is not written once, after the tested check")
        names = [x.get("name") for x in job.get("steps") or []]
        for index_name, child_name in PAIRS:
            if names.count(child_name) != 1 or names.count(index_name) != 1:
                problems.append(f"A4 {name}: '{child_name}' and '{index_name}' must each appear exactly once")
                continue
            idx, ch = step(job, index_name), step(job, child_name)
            if idx.get("if") != INDEX_IF[(name, index_name)]:
                problems.append(f"A4 {name}: '{index_name}' `if` is {idx.get('if')!r}, not {INDEX_IF[(name, index_name)]!r}")
            if ch.get("uses") != idx.get("uses"):
                problems.append(f"A4 {name}: '{child_name}' must use the same action as '{index_name}'")
            # Appending a conjunct is only the index's condition AND the guard if the index's has no `||`.
            if "||" in str(idx.get("if")) or ch.get("if") != f"{idx.get('if')} && {GUARD}":
                problems.append(f"A4 {name}: '{child_name}' `if` is not '{index_name}'s plus ' && {GUARD}'")
            w = ch.get("with") or {}
            if w.get("image-ref") != CHILD_REF:
                problems.append(f"A4 {name}: '{child_name}' image-ref is not {CHILD_REF}")
            if "sbom-file" in (idx.get("with") or {}) and w.get("sbom-file") != idx["with"]["sbom-file"]:
                problems.append(f"A4 {name}: '{child_name}' sbom-file differs from the index's")
            if set(w) != set(idx.get("with") or {}):
                problems.append(f"A4 {name}: '{child_name}' takes different inputs from '{index_name}'")
            if "Tag the release" not in names or not (names.index(STEP) < names.index(child_name) < names.index("Tag the release")):
                problems.append(f"A4 {name}: '{child_name}' must run after the tested check and before the tag")
    if len(bodies) == 2 and bodies[0] != bodies[1]:
        problems.append("A3 the build and push step bodies differ")
    return problems


def e2e(wf, test_wf):
    """A5: the e2e job uses exactly docker-release's sign/attest actions. A6: the guard job evaluates GUARD."""
    problems = []
    g = (test_wf.get("jobs") or {}).get("child-sign-guard") or {}
    cases = {(c.get("child_is_index"), c.get("want")) for c in (((g.get("strategy") or {}).get("matrix") or {}).get("include") or [])}
    probe = step(g, "Guarded like the arm64 sign")
    if probe is None or probe.get("if") != GUARD or cases != {(True, "skipped"), (False, "ran")}:
        problems.append(f"A6 test.yml child-sign-guard: the probe's `if` is not exactly {GUARD!r}, or the cases are not child==index->skipped and child!=index->ran")
    job = (test_wf.get("jobs") or {}).get("sign-arm64") or {}
    for pair in PAIRS:
        for n in pair:
            want = {step(wf["jobs"][j], n).get("uses") for j in ("build", "push") if step(wf["jobs"][j], n)}
            got = step(job, n)
            if got is None or len(want) != 1 or got.get("uses") not in want:
                problems.append(f"A5 test.yml sign-arm64: '{n}' does not use docker-release's {sorted(want)}")
    return problems


def digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def run_body(body, fixture, tested, pushed):
    """Run the step body by path with `docker` stubbed. Returns (exit code, outputs dict)."""
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        (d / "bin").mkdir()
        stub = d / "bin" / "docker"
        stub.write_text('#!/bin/bash\n[ "$1 $2 $3 $4" = "buildx imagetools inspect --raw" ] || exit 9\ncat "$FIXTURE"\n')
        stub.chmod(0o755)
        script = d / "body.sh"
        script.write_text(body)
        out = d / "github_output"
        out.write_text("")
        env = {
            "PATH": f"{d / 'bin'}:{os.environ['PATH']}",
            "FIXTURE": str(fixture),
            "REPO_URL": "111111111111.dkr.ecr.us-east-1.amazonaws.com/sbe/t",
            "TESTED": tested,
            "PUSHED": pushed,
            "GITHUB_OUTPUT": str(out),
        }
        rc = subprocess.run(["bash", "-e", str(script)], env=env, capture_output=True, text=True).returncode
        kv = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
        return rc, kv


def behaviour(body):
    idx = FX / "index-arm64-attestation.json"
    man = FX / "manifest-arm64.json"
    index_d, child_d = digest(idx), digest(man)
    names = [m["digest"] for m in json.loads(idx.read_text())["manifests"] if m["platform"]["architecture"] == "arm64"]
    assert names == [child_d], f"fixture: the index's arm64 entry {names} is not manifest-arm64.json {child_d}"
    other = "sha256:" + "0" * 64
    cases = [
        ("B1 index, tested child", idx, child_d, index_d, 0, child_d),
        ("B2 bare manifest", man, child_d, child_d, 0, child_d),
        ("B3 tested differs", idx, other, index_d, 1, None),
        ("B4 two arm64 entries", FX / "index-two-arm64.json", child_d, index_d, 1, None),
        ("B5 no arm64 entry", FX / "index-no-arm64.json", child_d, index_d, 1, None),
    ]
    problems = []
    for name, fx, tested, pushed, want_rc, want in cases:
        rc, kv = run_body(body, fx, tested, pushed)
        ok_rc = (rc == 0) if want_rc == 0 else (rc != 0)
        if not ok_rc or kv.get("manifest") != want:
            problems.append(f"{name}: exit {rc}, manifest={kv.get('manifest')!r} (want exit {'0' if want_rc == 0 else 'non-zero'}, manifest={want!r})")
        else:
            print(f"  ✅ {name}: exit {rc}, manifest={kv.get('manifest')}")
    return problems


def mutants(wf):
    def m_wf_out(w):
        call(w)["outputs"]["image_digest_arm64"]["value"] = DIGEST_WF.replace("image_digest", "image_digest_arm64", 1)

    def m_wf_index(w):
        call(w)["outputs"]["image_digest_arm64"]["value"] = DIGEST_WF

    def m_job_index(w):
        w["jobs"]["push"]["outputs"]["image_digest_arm64"] = DIGEST_JOB

    def m_job_tested(w):
        w["jobs"]["build"]["outputs"]["image_digest_arm64"] = "${{ steps.tested.outputs.manifest }}"

    def m_id_moved(w):
        st = step(w["jobs"]["build"], STEP)
        del st["id"]
        w["jobs"]["build"]["steps"][0]["id"] = "pushed_manifest"

    def m_write_before(w):
        st = step(w["jobs"]["push"], STEP)
        run = st["run"].replace("\n" + WRITE, "")
        st["run"] = run.replace('if [ "$child" != "$TESTED" ]; then', WRITE + '\nif [ "$child" != "$TESTED" ]; then')

    def m_write_pushed(w):
        for j in ("build", "push"):
            st = step(w["jobs"][j], STEP)
            st["run"] = st["run"].replace(WRITE, 'echo "manifest=${PUSHED}" >> "$GITHUB_OUTPUT"')

    def m_digest_changed(w):
        w["jobs"]["build"]["outputs"]["image_digest"] = OUT_JOB

    def drop(j, n):
        def f(w):
            w["jobs"][j]["steps"] = [x for x in w["jobs"][j]["steps"] if x.get("name") != n]
        return f

    def setw(j, n, k, v):
        def f(w):
            step(w["jobs"][j], n)["with"][k] = v
        return f

    def seti(j, n, k, v):
        def f(w):
            step(w["jobs"][j], n)[k] = v
        return f

    def after_tag(j, n):
        def f(w):
            st = w["jobs"][j]["steps"]
            x = step(w["jobs"][j], n)
            st.remove(x)
            st.insert([y.get("name") for y in st].index("Tag the release") + 1, x)
        return f

    INDEX_REF = "${{ inputs.ecr_repository_url }}@${{ steps.push.outputs.digest }}"
    return [
        ("M1 workflow output reads only build's", m_wf_out),
        ("M2 workflow output is the index digest", m_wf_index),
        ("M3 push job outputs the index digest", m_job_index),
        ("M4 build job outputs the unchecked tested manifest", m_job_tested),
        ("M5 the id moved to another step", m_id_moved),
        ("M6 written before the tested check", m_write_before),
        ("M7 writes the pushed (index) digest", m_write_pushed),
        ("M8 image_digest changed", m_digest_changed),
        ("M9 build: no 'Sign the arm64 image'", drop("build", "Sign the arm64 image")),
        ("M10 push: no 'Sign the arm64 image'", drop("push", "Sign the arm64 image")),
        ("M11 build: no 'Attest SBOM on the arm64 image'", drop("build", "Attest SBOM on the arm64 image")),
        ("M12 push: no 'Attest SBOM on the arm64 image'", drop("push", "Attest SBOM on the arm64 image")),
        ("M13 push: the arm64 sign signs the index", setw("push", "Sign the arm64 image", "image-ref", INDEX_REF)),
        ("M14 build: the arm64 attest attests the index", setw("build", "Attest SBOM on the arm64 image", "image-ref", INDEX_REF)),
        ("M15 build: the arm64 sign never runs", seti("build", "Sign the arm64 image", "if", "false")),
        ("M16 push: the arm64 attest has another sbom-file", setw("push", "Attest SBOM on the arm64 image", "sbom-file", "${{ steps.sbom.outputs.sbom-file }}")),
        ("M17 build: the arm64 sign uses another action version", seti("build", "Sign the arm64 image", "uses", "sbe-devops/security-actions/.github/actions/sign@v0.3.0")),
        ("M18 push: the arm64 sign runs after the tag", after_tag("push", "Sign the arm64 image")),
        ("M19 build: the arm64 attest runs after the tag", after_tag("build", "Attest SBOM on the arm64 image")),
        ("M20 both jobs move the arm64 sign to another version (the e2e test no longer matches)",
         lambda w: [seti(j, n, "uses", "sbe-devops/security-actions/.github/actions/sign@v0.9.9")(w)
                    for j in ("build", "push") for n in ("Sign image", "Sign the arm64 image")]),
        ("M21 push: the arm64 sign drops the child!=index guard", seti("push", "Sign the arm64 image", "if", "inputs.push && inputs.sign")),
        ("M22 build: the arm64 attest's guard is inverted (==)", lambda w: seti("build", "Attest SBOM on the arm64 image", "if",
         step(w["jobs"]["build"], "Attest SBOM on the arm64 image")["if"].replace(" != steps.push", " == steps.push"))(w)),
        ("M23 build: the guard compares the tested manifest (never differs, so never signs)", lambda w: seti("build", "Sign the arm64 image", "if",
         step(w["jobs"]["build"], "Sign the arm64 image")["if"].replace("steps.push.outputs.digest", "steps.tested.outputs.manifest"))(w)),
        ("M24 push: the guard is ORed in (signs whenever the index condition fails too)", lambda w: seti("push", "Attest SBOM on the arm64 image", "if",
         f"inputs.push && inputs.sbom || {GUARD}")(w)),
        ("M25 (PROOF Y3) push: the index sign AND the child both gain the guard (a bare release signed by nothing)",
         lambda w: [seti("push", n, "if", f"inputs.push && inputs.sign && {GUARD}")(w) if n == "Sign image"
                    else seti("push", n, "if", f"inputs.push && inputs.sign && {GUARD} && {GUARD}")(w)
                    for n in ("Sign image", "Sign the arm64 image")]),
        ("M26 build: the index attest gains the guard, the child keeps index + guard",
         lambda w: [seti("build", "Attest SBOM", "if", f"(inputs.push && inputs.sbom) && inputs.verify_command == '' && {GUARD}")(w),
                    seti("build", "Attest SBOM on the arm64 image", "if", f"(inputs.push && inputs.sbom) && inputs.verify_command == '' && {GUARD} && {GUARD}")(w)]),
        ("M27 push: the index sign loses inputs.sign", seti("push", "Sign image", "if", "inputs.push")),
    ]


def test_mutants():
    def probe(t):
        return step(t["jobs"]["child-sign-guard"], "Guarded like the arm64 sign")

    def cases(t):
        return t["jobs"]["child-sign-guard"]["strategy"]["matrix"]["include"]
    return [
        ("T1 the probe's `if` is not docker-release's guard", lambda t: probe(t).__setitem__("if", GUARD.replace("!=", "=="))),
        ("T2 the child==index case expects 'ran'", lambda t: [c.__setitem__("want", "ran") for c in cases(t) if c["child_is_index"]]),
        ("T3 only one case", lambda t: cases(t).pop()),
    ]


def main():
    wf = load()
    test_wf = yaml.safe_load(TEST_WF.read_text())
    failed = False
    print("== structure (A1-A5)")
    for p in structure(wf) + e2e(wf, test_wf):
        print(f"  🔴 {p}")
        failed = True
    if not failed:
        print("  ✅ A1-A5 hold")
    print("== behaviour (B1-B5), the step body run by path against captured manifests")
    body = step(wf["jobs"]["build"], STEP)["run"]
    for p in behaviour(body):
        print(f"  🔴 {p}")
        failed = True
    print("== mutants: each must be caught")
    for name, mutate in mutants(wf):
        w = copy.deepcopy(wf)
        mutate(w)
        caught = structure(w) + e2e(w, test_wf)
        if name.startswith("M7"):
            caught = caught + behaviour(step(w["jobs"]["build"], STEP)["run"])
        if caught:
            print(f"  ✅ {name}: caught ({caught[0]})")
        else:
            print(f"  🔴 {name}: NOT caught")
            failed = True
    print("== test.yml mutants (A6): each must be caught")
    for name, mutate in test_mutants():
        t = copy.deepcopy(test_wf)
        mutate(t)
        caught = e2e(wf, t)
        print(f"  ✅ {name}: caught ({caught[0]})" if caught else f"  🔴 {name}: NOT caught")
        failed = failed or not caught
    print("🔴 FAIL" if failed else "✅ PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
