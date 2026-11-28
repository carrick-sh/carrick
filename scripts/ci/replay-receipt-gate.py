#!/usr/bin/env python3
"""Replay a kernel-runtime receipt gate job's workflow steps for one real push.

Known-answer harness for #2818 (carried failures). It runs the *verbatim*
`run:` bodies of the "Select the nearest trusted receipt baseline" and
"Compare using the selected baseline's code" steps from
`.github/workflows/kernel-runtime.yml`, for one lane, in a runner-shaped
layout:

    <work>/workspace            GITHUB_WORKSPACE (gate-record/ lands here)
    <work>/workspace/selector   full-history checkout of the push's event.before
    <work>/workspace/baseline   depth-1 checkout of the selected baseline, as
                                actions/checkout does (only when reuse=false)
    <work>/temp                 RUNNER_TEMP (candidate/, baseline/ downloads)

The candidate receipts are the real `receipt-<lane>-<tip>-*` artifacts of
the tip's trusted push run, downloaded the way actions/download-artifact
does with a pattern (one directory per artifact). Each tree's
`target/release/carrick-xtask` is the xtask binary given on the command
line, so a leg chooses whether the selector and the baseline run main's
code or the head's.

GitHub reads go to the real API with the caller's `gh` login. The only
synthetic input is `--record SHA`: a gate record for that commit's newest
trusted receipt, served by a `gh` wrapper on PATH as if that commit's own
gate had uploaded it (the artifact listing gains `gate-<lane>-<sha>-<n>`, and
`gh run download --name` of it yields the record). That stands in for the
record a landed workflow would have written, which main does not have yet.

The harness checks the outcome against `--expect-*` and prints one
`REPLAY <lane> PASS|FAIL ...` line; its exit status is 0 only on PASS.
"""

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import yaml

REPO = "carrick-sh/carrick"
WORKFLOW = ".github/workflows/kernel-runtime.yml"
SELECT_STEP = "Select the nearest trusted receipt baseline"
GATE_STEP = "Compare using the selected baseline's code"


def sh(*args, cwd=None, check=True, capture=False):
    out = subprocess.run(
        args, cwd=cwd, check=check, text=True,
        stdout=subprocess.PIPE if capture else None,
    )
    return out.stdout if capture else out.returncode


def gh_json(endpoint):
    return json.loads(sh("gh", "api", "--method", "GET", endpoint, capture=True))


def step_bodies(workflow, lane):
    """The selector and gate `run:` bodies of `lane`'s gate job, verbatim."""
    doc = yaml.safe_load(Path(workflow).read_text())
    found = []
    for job_id, job in doc["jobs"].items():
        steps = {s.get("name"): s for s in job.get("steps", [])}
        sel, gate = steps.get(SELECT_STEP), steps.get(GATE_STEP)
        if sel and gate and f"select-baseline --lane {lane} " in sel["run"]:
            found.append((job_id, sel, gate))
    if len(found) != 1:
        sys.exit(f"expected one gate job for lane {lane}, found {[f[0] for f in found]}")
    return found[0]


def trusted_runs(sha):
    """Trusted kernel-runtime runs of `sha` (push on main, or owner dispatch)."""
    listing = gh_json(
        f"repos/{REPO}/actions/workflows/kernel-runtime.yml/runs?head_sha={sha}&per_page=100"
    )
    runs = []
    for run in listing["workflow_runs"]:
        ok_event = run["event"] == "push" or (
            run["event"] == "workflow_dispatch"
            and run["actor"]["login"] == "tjfontaine"
            and run["triggering_actor"]["login"] == "tjfontaine"
        )
        if run["head_sha"] == sha and run["head_branch"] == "main" and ok_event:
            runs.append(run)
    return runs


def newest_receipt(lane, sha):
    """(run id, artifact name) of the newest trusted receipt, as the xtask picks it."""
    prefix = f"receipt-{lane}-{sha}-"
    for run in trusted_runs(sha):
        arts = gh_json(f"repos/{REPO}/actions/runs/{run['id']}/artifacts?per_page=100")
        best = None
        for art in arts["artifacts"]:
            name = art["name"]
            if art["expired"] or not name.startswith(prefix):
                continue
            tail = name[len(prefix):]
            if tail.isdigit() and (best is None or int(tail) > best[0]):
                best = (int(tail), name)
        if best:
            return run["id"], best[1]
    sys.exit(f"no trusted {lane} receipt for {sha}")


GH_WRAPPER = r'''#!/usr/bin/env python3
# Replay `gh` wrapper: adds synthetic gate records (see replay-receipt-gate.py).
import json, os, re, shutil, subprocess, sys
REAL = os.environ["REPLAY_REAL_GH"]
FIX = json.load(open(os.environ["REPLAY_RECORDS"]))
args = sys.argv[1:]
log = open(os.environ["REPLAY_GH_LOG"], "a")
log.write(json.dumps(args) + "\n")
log.close()
if args[:1] == ["api"]:
    endpoint = next((a for a in args[1:] if a.startswith("repos/")), "")
    m = re.match(r"repos/[^/]+/[^/]+/actions/runs/(\d+)/artifacts", endpoint)
    if m and m.group(1) in FIX:
        out = subprocess.run([REAL] + args, stdout=subprocess.PIPE, check=True, text=True).stdout
        data = json.loads(out)
        for rec in FIX[m.group(1)]:
            data["artifacts"].append({"id": 0, "name": rec["name"], "expired": False})
        data["total_count"] = len(data["artifacts"])
        sys.stdout.write(json.dumps(data))
        sys.exit(0)
if args[:2] == ["run", "download"] and "--name" in args:
    run, name = args[2], args[args.index("--name") + 1]
    for rec in FIX.get(run, []):
        if rec["name"] == name:
            dest = args[args.index("--dir") + 1]
            os.makedirs(dest, exist_ok=True)
            shutil.copy(rec["path"], os.path.join(dest, "gate-record.json"))
            sys.exit(0)
os.execv(REAL, [REAL] + args)
'''


def install_xtask(tree, xtask):
    dest = tree / "target" / "release"
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy(xtask, dest / "carrick-xtask")


def parse_outputs(path):
    out = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lane", required=True, choices=["kvm", "el1-native"])
    ap.add_argument("--tip", required=True, help="pushed SHA (GITHUB_SHA)")
    ap.add_argument("--before", required=True, help="the push's event.before")
    ap.add_argument("--workflow", default=WORKFLOW)
    ap.add_argument("--selector-xtask", required=True, type=Path)
    ap.add_argument("--baseline-xtask", required=True, type=Path)
    ap.add_argument("--source", required=True, type=Path, help="a local clone with full history")
    ap.add_argument("--work", required=True, type=Path)
    ap.add_argument("--run-attempt", default="1")
    ap.add_argument("--record", action="append", default=[], metavar="SHA",
                    help="serve a gate record judging SHA's newest receipt")
    ap.add_argument("--record-file", action="append", default=[], metavar="SHA=PATH",
                    help="serve the gate record at PATH (an earlier leg's) as SHA's own upload")
    ap.add_argument("--expect-baseline", help="SHA the selector must choose")
    ap.add_argument("--expect-unresolved", choices=["empty", "nonempty"],
                    help="whether the written record carries unresolved keys")
    ap.add_argument("--expect-select-exit", type=int, default=0)
    ap.add_argument("--expect-gate-exit", type=int, default=0)
    ap.add_argument("--expect-record-origin", choices=["gate", "predates", "none"])
    ap.add_argument("--expect-key", action="append", default=[], metavar="KEY=BASE",
                    help="the written record carries KEY, NEW against BASE")
    ap.add_argument("--expect-no-key", action="append", default=[], metavar="KEY",
                    help="the written record does not carry KEY")
    ap.add_argument("--expect-select-output", action="append", default=[],
                    help="a substring the selector's stdout must contain")
    a = ap.parse_args()

    lane = a.lane
    work = a.work.resolve()
    if work.exists():
        shutil.rmtree(work)
    ws, temp, bindir = work / "workspace", work / "temp", work / "bin"
    for d in (ws, temp, bindir):
        d.mkdir(parents=True)
    job_id, select, gate = step_bodies(a.workflow, lane)

    # Synthetic records, keyed by the run whose listing they join.
    fixtures = {}
    for sha in a.record:
        run, receipt = newest_receipt(lane, sha)
        attempt = receipt.rsplit("-", 1)[1]
        path = work / f"record-{sha}.json"
        path.write_text(json.dumps({
            "lane": lane, "candidate": sha, "receipt": receipt,
            "origin": "predates", "unresolved": {},
        }))
        fixtures.setdefault(str(run), []).append(
            {"name": f"gate-{lane}-{sha}-{attempt}", "path": str(path)})
    for spec in a.record_file:
        sha, path = spec.split("=", 1)
        run, receipt = newest_receipt(lane, sha)
        record = json.loads(Path(path).read_text())
        if record.get("candidate") != sha or record.get("receipt") != receipt:
            sys.exit(f"{path} does not judge {sha}'s newest receipt {receipt}")
        copy = work / f"record-{sha}.json"
        shutil.copy(path, copy)
        attempt = receipt.rsplit("-", 1)[1]
        fixtures.setdefault(str(run), []).append(
            {"name": f"gate-{lane}-{sha}-{attempt}", "path": str(copy)})
    (work / "records.json").write_text(json.dumps(fixtures))
    real_gh = shutil.which("gh")
    wrapper = bindir / "gh"
    wrapper.write_text(GH_WRAPPER)
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)

    # Candidate receipts, one directory per artifact (download-artifact pattern).
    tip_run, _ = newest_receipt(lane, a.tip)
    sh("gh", "run", "download", str(tip_run), "--repo", REPO,
       "--pattern", f"receipt-{lane}-{a.tip}-*", "--dir", str(temp / "candidate"))

    # The selector tree: event.before with full history.
    selector = ws / "selector"
    sh("git", "clone", "-q", "--shared", "--no-checkout", str(a.source), str(selector))
    sh("git", "-C", str(selector), "remote", "set-url", "origin", f"https://github.com/{REPO}.git")
    sh("git", "-C", str(selector), "checkout", "-q", "--detach", a.before)
    install_xtask(selector, a.selector_xtask)

    env = dict(os.environ)
    env.update({
        "PATH": f"{bindir}:{env['PATH']}",
        "REPLAY_REAL_GH": real_gh,
        "REPLAY_RECORDS": str(work / "records.json"),
        "REPLAY_GH_LOG": str(work / "gh-calls.jsonl"),
        "GH_TOKEN": sh(real_gh, "auth", "token", capture=True).strip(),
        "GITHUB_SHA": a.tip,
        "GITHUB_RUN_ATTEMPT": a.run_attempt,
        "GITHUB_REPOSITORY": REPO,
        "GITHUB_WORKSPACE": str(ws),
        "RUNNER_TEMP": str(temp),
        "GITHUB_OUTPUT": str(work / "select-output"),
        "GITHUB_STEP_SUMMARY": str(work / "summary.md"),
        "BEFORE_SHA": a.before,
    })

    def run_step(name, body, cwd, extra):
        script = work / f"{name}.sh"
        script.write_text(body)
        log = work / f"{name}.log"
        step_env = dict(env, **extra)
        with open(log, "w") as fh:
            rc = subprocess.run(
                ["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", str(script)],
                cwd=cwd, env=step_env, stdout=fh, stderr=subprocess.STDOUT,
            ).returncode
        return rc, log.read_text()

    problems = []
    sel_rc, sel_log = run_step("select", select["run"], selector, {})
    outputs = parse_outputs(work / "select-output")
    if sel_rc != a.expect_select_exit:
        problems.append(f"selector exit {sel_rc}, expected {a.expect_select_exit}")
    for needle in a.expect_select_output:
        if needle not in sel_log:
            problems.append(f"selector output lacks {needle!r}")
    gate_rc, record = None, None
    if sel_rc == 0:
        base = outputs.get("sha", "")
        if a.expect_baseline and base != a.expect_baseline:
            problems.append(f"selected baseline {base}, expected {a.expect_baseline}")
        if outputs.get("reuse") == "true":
            cwd = selector
        else:
            cwd = ws / "baseline"
            cwd.mkdir()
            sh("git", "init", "-q", cwd=cwd)
            sh("git", "remote", "add", "origin", f"https://github.com/{REPO}.git", cwd=cwd)
            sh("git", "fetch", "-q", "--no-tags", "--depth=1", "origin", base, cwd=cwd)
            sh("git", "checkout", "-q", "--detach", "FETCH_HEAD", cwd=cwd)
            install_xtask(cwd, a.baseline_xtask)
        if outputs.get("reuse") == "true" and a.baseline_xtask.resolve() != a.selector_xtask.resolve():
            # reuse=true runs the selector tree's code, as the workflow does.
            print(f"note: reuse=true, the gate runs the selector's xtask {a.selector_xtask}")
        gate_rc, gate_log = run_step("gate", gate["run"], cwd, {"BASE_SHA": base})
        if gate_rc != a.expect_gate_exit:
            problems.append(f"gate exit {gate_rc}, expected {a.expect_gate_exit}")
        rec_path = ws / "gate-record" / "gate-record.json"
        if rec_path.exists():
            record = json.loads(rec_path.read_text())
            want_receipt = None
            for d in sorted((temp / "candidate").iterdir()):
                want_receipt = d.name  # attempt 1 replays have one
            if record.get("candidate") != a.tip or record.get("lane") != lane:
                problems.append(f"record names {record.get('lane')} {record.get('candidate')}")
            if record.get("receipt") != want_receipt:
                problems.append(f"record judged {record.get('receipt')}, candidate is {want_receipt}")
        if a.expect_unresolved and record is not None:
            has = bool(record.get("unresolved"))
            if has != (a.expect_unresolved == "nonempty"):
                problems.append(f"record unresolved {record.get('unresolved')}, expected {a.expect_unresolved}")
        unresolved = (record or {}).get("unresolved", {})
        for spec in a.expect_key:
            key, base_sha = spec.rsplit("=", 1)
            if unresolved.get(key) != base_sha:
                problems.append(f"record carries {key} as {unresolved.get(key)}, expected {base_sha}")
        for key in a.expect_no_key:
            if key in unresolved:
                problems.append(f"record still carries {key}")
        origin = record["origin"] if record else "none"
        if a.expect_record_origin and origin != a.expect_record_origin:
            problems.append(f"record origin {origin}, expected {a.expect_record_origin}")

    verdict = "FAIL" if problems else "PASS"
    summary = (
        f"REPLAY {lane} {verdict} job={job_id} tip={a.tip[:10]} before={a.before[:10]} "
        f"select_exit={sel_rc} baseline={outputs.get('sha', '-')[:10]} reuse={outputs.get('reuse', '-')} "
        f"gate_exit={gate_rc} record={json.dumps(record, sort_keys=True) if record else 'none'}"
    )
    (work / "verdict.txt").write_text(summary + "\n" + "\n".join(problems) + "\n")
    print(summary)
    for p in problems:
        print(f"  - {p}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
