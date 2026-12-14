#!/usr/bin/env python3
"""tests/mirror-waiver-cap.py: image-mirror caps a waiver at 30 days, on the workflow's own bytes.

The waiver ruling (ORCA 2026-12-03) allows a third-party waiver at most 30 days. security-actions' scan
allows 90 for every consumer, so image-mirror's "Write the ignore file" step enforces 30 before the scan.
This reads that step's `run:` body out of image-mirror.yml and runs it by path, with TRIVYIGNORE and
GITHUB_WORKSPACE as the runner sets them, dated relative to today (UTC, as the step reads it):
  W1 +30 days (a YAML date)                 -> passes, and the file is written
  W2 +31 days                               -> fails
  W3 +30 days, quoted                       -> passes
  W4 +31 days, quoted                       -> fails
  W5 two entries, +5 and +31                -> fails (every entry is checked)
  W6 today                                  -> passes (a lapsed date is the scan's to refuse)
  W7 expired_at not a date                  -> fails, closed
  W8 no vulnerabilities list                -> fails, closed
  S1 the step runs before the scan step, under the scan's own `if` plus a non-empty input.
Then each mutant of the step must be caught by at least one case.

usage: mirror-waiver-cap.py [<repo root>]
"""
import datetime
import os
import pathlib
import subprocess
import sys
import tempfile

import yaml

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parent.parent)
WF = root / ".github" / "workflows" / "image-mirror.yml"
STEP = "Write the ignore file"


def load():
    return yaml.safe_load(WF.read_text())


def steps(wf):
    out = []
    for job in (wf.get("jobs") or {}).values():
        out.extend(job.get("steps") or [])
    return out


def body_of(wf):
    st = [s for s in steps(wf) if s.get("name") == STEP]
    assert len(st) == 1, f"expected one step named {STEP!r}, found {len(st)}"
    return st[0]["run"]


def entry(cve, exp, quoted=False):
    d = f'"{exp.isoformat()}"' if quoted else exp.isoformat()
    return f"  - id: {cve}\n    statement: Fixed upstream in x/net 0.62.0; no upstream image yet (tracker #1).\n    expired_at: {d}\n"


def run(body, content):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "ws").mkdir()
        script = d / "body.sh"
        script.write_text(body)
        env = {"PATH": os.environ["PATH"], "TRIVYIGNORE": content, "GITHUB_WORKSPACE": str(d / "ws")}
        p = subprocess.run(["bash", "-e", str(script)], env=env, capture_output=True, text=True)
        written = (d / "ws" / "sbe-mirror-ignore.yaml").exists()
        return p.returncode, written, (p.stdout + p.stderr).strip().splitlines()[-1:] or [""]


def cases():
    today = datetime.datetime.now(datetime.timezone.utc).date()
    day = datetime.timedelta(days=1)
    v = "vulnerabilities:\n"
    return [
        ("W1 +30 days passes", v + entry("CVE-2026-78661", today + 30 * day), True),
        ("W2 +31 days fails", v + entry("CVE-2026-78661", today + 31 * day), False),
        ("W3 +30 days quoted passes", v + entry("CVE-2026-78661", today + 30 * day, True), True),
        ("W4 +31 days quoted fails", v + entry("CVE-2026-78661", today + 31 * day, True), False),
        ("W5 one of two entries at +31 fails", v + entry("CVE-2026-1", today + 5 * day) + entry("CVE-2026-2", today + 31 * day), False),
        ("W6 today passes", v + entry("CVE-2026-78661", today), True),
        ("W7 a non-date fails", v + "  - id: CVE-2026-78661\n    statement: Fixed upstream; no upstream image yet.\n    expired_at: soon\n", False),
        ("W8 no vulnerabilities list fails", "misconfigurations: []\n", False),
    ]


def behaviour(body, quiet=False):
    problems = []
    for name, content, want_pass in cases():
        rc, written, last = run(body, content)
        ok = (rc == 0) if want_pass else (rc != 0)
        if ok:
            if not quiet:
                print(f"  ✅ {name}: exit {rc}" + ("" if rc else f" (file written: {written})"))
        else:
            problems.append(f"{name}: exit {rc}, want {'0' if want_pass else 'non-zero'} ({last[0][:160]})")
    return problems


def structure(wf):
    problems = []
    for job in (wf.get("jobs") or {}).values():
        names = [s.get("name") for s in job.get("steps") or []]
        if STEP not in names:
            continue
        scan = [i for i, s in enumerate(job["steps"]) if "security-actions/.github/actions/scan@" in str(s.get("uses", ""))]
        w = names.index(STEP)
        if len(scan) != 1 or not w < scan[0]:
            problems.append("S1 the write step must run before the one scan step")
            continue
        sc, ws = job["steps"][scan[0]], job["steps"][w]
        if ws.get("if") != f"{sc.get('if')} && inputs.trivyignore != ''":
            problems.append(f"S1 the write step's `if` is {ws.get('if')!r}, not the scan's plus a non-empty input")
    return problems


def mutants(body):
    def sub(a, b):
        assert body.count(a) == 1, f"mutant anchor not found exactly once: {a!r}"
        return body.replace(a, b)
    start = body.index("          python3 - ") if "          python3 - " in body else body.index("python3 - ")
    return [
        ("M1 the cap check is dropped", body[:start] + "\n"),
        ("M2 MAX_DAYS 30 -> 31", sub("MAX_DAYS = 30", "MAX_DAYS = 31")),
        ("M3 MAX_DAYS 30 -> 90 (the scan's ceiling)", sub("MAX_DAYS = 30", "MAX_DAYS = 90")),
        ("M4 > becomes >= (off by one)", sub("(exp - today).days > MAX_DAYS", "(exp - today).days >= MAX_DAYS")),
        ("M5 only the first entry is checked", sub("for i, v in enumerate(vulns):", "for i, v in enumerate(vulns[:1]):")),
        ("M6 a quoted date is not parsed", sub("exp = datetime.date.fromisoformat(exp)", "exp = exp")),
        ("M7 an unreadable date passes", sub('print(f"::error::trivyignore entry {i}: expired_at must be a date (YYYY-MM-DD)"); bad += 1', "pass")),
        ("M8 no list passes", sub('sys.exit("::error::trivyignore: no vulnerabilities list to check")', "sys.exit(0)")),
    ]


def main():
    wf = load()
    body = body_of(wf)
    failed = False
    print("== behaviour (W1-W8): the step's own bytes, run by path")
    for p in behaviour(body):
        print(f"  🔴 {p}")
        failed = True
    print("== structure (S1)")
    for p in structure(wf):
        print(f"  🔴 {p}")
        failed = True
    if not structure(wf):
        print("  ✅ S1 holds")
    print("== mutants: each must be caught")
    for name, mbody in mutants(body):
        caught = behaviour(mbody, quiet=True)
        if caught:
            print(f"  ✅ {name}: caught ({caught[0]})")
        else:
            print(f"  🔴 {name}: NOT caught")
            failed = True
    w = load()
    for j in w["jobs"].values():
        for s in j.get("steps") or []:
            if s.get("name") == STEP:
                s["if"] = "inputs.trivy_scan"
    print(("  ✅" if structure(w) else "  🔴") + " M9 the write step's `if` drops the non-empty check: " + ("caught" if structure(w) else "NOT caught"))
    failed = failed or not structure(w)
    print("🔴 FAIL" if failed else "✅ PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
