#!/usr/bin/env python3
"""tests/mirror-origin.py: who decides `artifact-origin`, measured on the workflows' own bytes.

security-actions' scan (v0.7.0) takes `artifact-origin`: `built` (strict: a CVE with a fixed version is never
ignored) or `third_party` (an image we mirror: an entry may waive a CVE no upstream release fixes yet). The
library decides it, never the caller, or a caller could relax the rule for an image SBE builds. So:
  O1 every scan call in .github/workflows/ that sets artifact-origin sets a LITERAL (no expression);
  O2 image-mirror.yml's scan sets exactly `third_party`; no other workflow sets `third_party`;
  O3 no workflow_call input is named like artifact-origin (no way to forward one);
  O4 image-mirror's trivyignore reaches the scan only as the fixed file name, written from env (not pasted).
usage: mirror-origin.py [<repo root>]
"""
import pathlib
import re
import sys

import yaml

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
fails = 0


def check(ok, msg):
    global fails
    print(("ok    " if ok else "FAIL  ") + msg)
    fails += 0 if ok else 1


scans = []
for wf in sorted((root / ".github" / "workflows").glob("*.y*ml")):
    d = yaml.safe_load(wf.read_text()) or {}
    on = d.get(True, d.get("on")) or {}
    call = (on.get("workflow_call") or {}) if isinstance(on, dict) else {}
    names = [n for n in (call.get("inputs") or {})]
    check(not any(re.search(r"artifact.?origin", n, re.I) for n in names),
          f"O3 {wf.name}: no workflow_call input forwards artifact-origin: {names}")
    for jn, job in (d.get("jobs") or {}).items():
        for st in (job.get("steps") or []):
            if "security-actions/.github/actions/scan@" in str(st.get("uses", "")):
                scans.append((wf.name, jn, st))

for wf, jn, st in scans:
    w = st.get("with") or {}
    if "artifact-origin" in w:
        check("${{" not in str(w["artifact-origin"]), f"O1 {wf}/{jn}: artifact-origin is a literal: {w['artifact-origin']!r}")
    origin = w.get("artifact-origin", "built")
    if wf == "image-mirror.yml":
        check(origin == "third_party", f"O2 image-mirror.yml: the scan's artifact-origin is exactly third_party: {origin!r}")
        check(w.get("trivyignore") == "${{ inputs.trivyignore != '' && 'sbe-mirror-ignore.yaml' || '' }}",
              f"O4 image-mirror.yml: trivyignore reaches the scan only as the fixed file name: {w.get('trivyignore')!r}")
    else:
        check(origin != "third_party", f"O2 {wf}/{jn}: only image-mirror scans as third_party: {origin!r}")

mirror = yaml.safe_load((root / ".github/workflows/image-mirror.yml").read_text())
writer = [s for s in mirror["jobs"]["mirror"]["steps"] if s.get("name") == "Write the ignore file"]
check(len(writer) == 1 and "inputs.trivyignore" in str(writer[0].get("env", {}).get("TRIVYIGNORE", ""))
      and "${{" not in writer[0].get("run", ""),
      "O4 image-mirror.yml: the ignore file is written from env, no expression in its run:")
check(any(wf == "image-mirror.yml" for wf, _, _ in scans), "image-mirror.yml has a scan step (the checks above ran on it)")

print(f"mirror-origin: {'all checks passed' if not fails else f'{fails} FAILED'}")
sys.exit(1 if fails else 0)
