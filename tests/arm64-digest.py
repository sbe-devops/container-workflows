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
  A3 the two jobs' step bodies are identical, and the output is written AFTER the tested check.
Behaviour: the step body runs, by path, with `docker` stubbed to print a real manifest captured
from a docker-release-shaped push (buildx, linux/arm64, provenance default, push-by-digest):
  B1 index (arm64 + attestation), tested == its arm64 child  -> exit 0, manifest = the child;
  B2 bare manifest (provenance off)                          -> exit 0, manifest = the pushed digest;
  B3 tested != the pushed arm64 manifest                     -> exit 1, NO manifest written;
  B4 an index with two linux/arm64 entries                    -> exit 1, NO manifest written;
  B5 an index with no linux/arm64 entry                       -> exit 1, NO manifest written.
Then each structural property is broken in a copy, and each break must be caught.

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
WF = ROOT / ".github" / "workflows" / "docker-release.yml"
FX = ROOT / "tests" / "fixtures" / "arm64-digest"
STEP = "The pushed image is the tested image"
WRITE = 'echo "manifest=${child}" >> "$GITHUB_OUTPUT"'
OUT_WF = "${{ jobs.build.outputs.image_digest_arm64 || jobs.push.outputs.image_digest_arm64 }}"
OUT_JOB = "${{ steps.pushed_manifest.outputs.manifest }}"
DIGEST_WF = "${{ jobs.build.outputs.image_digest || jobs.push.outputs.image_digest }}"
DIGEST_JOB = "${{ steps.push.outputs.digest }}"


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
    if len(bodies) == 2 and bodies[0] != bodies[1]:
        problems.append("A3 the build and push step bodies differ")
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

    return [
        ("M1 workflow output reads only build's", m_wf_out),
        ("M2 workflow output is the index digest", m_wf_index),
        ("M3 push job outputs the index digest", m_job_index),
        ("M4 build job outputs the unchecked tested manifest", m_job_tested),
        ("M5 the id moved to another step", m_id_moved),
        ("M6 written before the tested check", m_write_before),
        ("M7 writes the pushed (index) digest", m_write_pushed),
        ("M8 image_digest changed", m_digest_changed),
    ]


def main():
    wf = load()
    failed = False
    print("== structure (A1-A3)")
    for p in structure(wf) or []:
        print(f"  🔴 {p}")
        failed = True
    if not failed:
        print("  ✅ A1-A3 hold")
    print("== behaviour (B1-B5), the step body run by path against captured manifests")
    body = step(wf["jobs"]["build"], STEP)["run"]
    for p in behaviour(body):
        print(f"  🔴 {p}")
        failed = True
    print("== mutants: each must be caught")
    for name, mutate in mutants(wf):
        w = copy.deepcopy(wf)
        mutate(w)
        caught = structure(w)
        if name.startswith("M7"):
            caught = caught + behaviour(step(w["jobs"]["build"], STEP)["run"])
        if caught:
            print(f"  ✅ {name}: caught ({caught[0]})")
        else:
            print(f"  🔴 {name}: NOT caught")
            failed = True
    print("🔴 FAIL" if failed else "✅ PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
