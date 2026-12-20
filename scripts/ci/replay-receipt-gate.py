#!/usr/bin/env python3
"""Replay kernel-runtime gate or seed steps against real receipts.

Known-answer harness for #2818 (carried failures). It runs the *verbatim*
`run:` bodies of the "Select the nearest trusted receipt baseline" and
"Compare using the selected baseline's code" steps, or the seed-record step, from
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

GitHub reads go to the real API with the caller's `gh` login.
`--record SHA` supplies a synthetic gate record for that commit's newest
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
import re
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
GATE_UPLOAD = "Upload this gate's record for the next push"
SEED_JOB = "seed-gate-records"
SEED_STEP = "Write the seed record"
SEED_UPLOAD = "Upload the seed record"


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
    found = []
    for job_id, job in workflow["jobs"].items():
        steps = {s.get("name"): s for s in job.get("steps", [])}
        sel, gate = steps.get(SELECT_STEP), steps.get(GATE_STEP)
        if sel and gate and f"select-baseline --lane {lane} " in sel["run"]:
            found.append((job_id, sel, gate, steps[GATE_UPLOAD]))
    if len(found) != 1:
        sys.exit(f"expected one gate job for lane {lane}, found {[f[0] for f in found]}")
    return found[0]


def render(template, context):
    return re.sub(r"\$\{\{\s*([\w.]+)\s*\}\}", lambda m: str(context[m[1]]), template)


def condition(expression, context, workspace, success):
    # The workflow uses a conjunction of explicit guards. Fail on syntax
    # outside that subset so a changed policy cannot silently pass replay.
    if expression is None:
        return success
    expression = expression.strip().removeprefix("${{").removesuffix("}}").strip()
    terms = []
    for term in re.split(r"\s*&&\s*", expression):
        match = re.fullmatch(r"([\w.]+) == '([^']*)'", term)
        files = re.fullmatch(r"hashFiles\('([^']+)'\) != ''", term)
        if term == "!cancelled()":
            terms.append(not context["cancelled()"])
        elif term in ("success()", "failure()", "always()"):
            terms.append({"success()": success, "failure()": not success, "always()": True}[term])
        elif match:
            terms.append(context[match[1]] == match[2])
        elif files:
            terms.append(any(path.is_file() for path in workspace.glob(files[1])))
        elif term in context and isinstance(context[term], bool):
            terms.append(context[term])
        else:
            raise ValueError(f"unsupported replay condition {term!r}")
    explicit_status = re.search(r"\b(cancelled|success|failure|always)\(\)", expression)
    return all(terms) and bool(explicit_status or success)


def upload_name(step, context, workspace, success, problems):
    record_path = workspace / "gate-record" / "gate-record.json"
    enabled = condition(step.get("if"), context, workspace, success)
    if enabled != record_path.is_file():
        problems.append(f"{step['name']}: upload enabled={enabled}, record exists={record_path.is_file()}")
    if not enabled:
        return None
    name = render(step["with"]["name"], context)
    expected = f"gate-{context['matrix.lane']}-{context['github.sha']}-{context['github.run_attempt']}"
    if name != expected:
        problems.append(f"{step['name']}: artifact name {name}, expected {expected}")
    if workspace / step["with"]["path"] != record_path:
        problems.append(f"{step['name']}: upload path does not name {record_path}")
    return name


def newest_push_receipt(lane, sha):
    """Return the newest retained receipt from a trusted main push."""
    prefix = f"receipt-{lane}-{sha}-"
    listing = gh_json(
        f"repos/{REPO}/actions/workflows/kernel-runtime.yml/runs?head_sha={sha}&per_page=100"
    )
    for run in listing["workflow_runs"]:
        if run["event"] != "push" or run["head_sha"] != sha or run["head_branch"] != "main":
            continue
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
    sys.exit(f"no trusted {lane} push receipt for {sha}")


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
                    help="serve a gate record judging SHA's newest push receipt")
    ap.add_argument("--record-file", action="append", default=[], metavar="SHA=PATH",
                    help="serve the gate record at PATH (an earlier leg's) as SHA's own upload")
    ap.add_argument("--expect-baseline", help="SHA the selector must choose")
    ap.add_argument("--expect-unresolved", choices=["empty", "nonempty"],
                    help="whether the written record carries unresolved keys")
    ap.add_argument("--expect-select-exit", type=int, default=0)
    ap.add_argument("--expect-gate-exit", type=int, default=0)
    ap.add_argument("--expect-record-origin", choices=["gate", "predates", "seed", "bootstrap", "none"])
    ap.add_argument("--expect-key", action="append", default=[], metavar="KEY=BASE",
                    help="the written record carries KEY, NEW against BASE")
    ap.add_argument("--expect-no-key", action="append", default=[], metavar="KEY",
                    help="the written record does not carry KEY")
    ap.add_argument("--expect-select-output", action="append", default=[],
                    help="a substring the selector's stdout must contain")
    ap.add_argument("--seed-dispatch", choices=["explicit", "routine"])
    ap.add_argument("--expect-gate-output", action="append", default=[])
    a = ap.parse_args()

    lane = a.lane
    work = a.work.resolve()
    if work.exists():
        shutil.rmtree(work)
    ws, temp, bindir = work / "workspace", work / "temp", work / "bin"
    for d in (ws, temp, bindir):
        d.mkdir(parents=True)
    workflow = yaml.safe_load(Path(a.workflow).read_text())
    job_id, select, gate, upload = step_bodies(workflow, lane)
    context = {
        "matrix.lane": lane,
        "github.sha": a.tip,
        "github.run_attempt": a.run_attempt,
        "github.event_name": "workflow_dispatch" if a.seed_dispatch else "push",
        "github.ref": "refs/heads/main",
        "github.actor": "tjfontaine",
        "github.triggering_actor": "tjfontaine",
        "cancelled()": False,
    }
    if a.seed_dispatch:
        # PyYAML's YAML 1.1 loader treats an unquoted `on` key as a boolean.
        triggers = workflow.get("on", workflow.get(True))
        inputs = triggers["workflow_dispatch"]["inputs"]
        for field in ("scoreboard_branch", "fixtures_sha", "seed_gate_records"):
            context[f"inputs.{field}"] = inputs[field]["default"]
        if a.seed_dispatch == "explicit":
            context["inputs.seed_gate_records"] = True

    def fixture_name(sha, attempt):
        return render(upload["with"]["name"], {
            **context, "github.sha": sha, "github.run_attempt": attempt,
        })

    # Synthetic records, keyed by the run whose listing they join.
    fixtures = {}
    for sha in a.record:
        run, receipt = newest_push_receipt(lane, sha)
        attempt = receipt.rsplit("-", 1)[1]
        path = work / f"record-{sha}.json"
        path.write_text(json.dumps({
            "lane": lane, "candidate": sha, "receipt": receipt,
            "origin": "predates", "unresolved": {},
        }))
        fixtures.setdefault(str(run), []).append(
            {"name": fixture_name(sha, attempt), "path": str(path)})
    for spec in a.record_file:
        sha, path = spec.split("=", 1)
        run, receipt = newest_push_receipt(lane, sha)
        record = json.loads(Path(path).read_text())
        if record.get("candidate") != sha or record.get("receipt") != receipt:
            sys.exit(f"{path} does not judge {sha}'s newest push receipt {receipt}")
        copy = work / f"record-{sha}.json"
        shutil.copy(path, copy)
        attempt = receipt.rsplit("-", 1)[1]
        fixtures.setdefault(str(run), []).append(
            {"name": fixture_name(sha, attempt), "path": str(copy)})
    (work / "records.json").write_text(json.dumps(fixtures))
    real_gh = shutil.which("gh")
    wrapper = bindir / "gh"
    wrapper.write_text(GH_WRAPPER)
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IEXEC)

    # Candidate receipts, one directory per artifact (download-artifact pattern).
    tip_run, _ = newest_push_receipt(lane, a.tip)
    sh("gh", "run", "download", str(tip_run), "--repo", REPO,
       "--pattern", f"receipt-{lane}-{a.tip}-*", "--dir", str(temp / "candidate"))

    # The selector tree: event.before with full history.
    selector = ws / "selector"
    if not a.seed_dispatch:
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
        "GITHUB_RUN_ID": str(tip_run),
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
    gate_rc, record, uploaded = None, None, None
    sel_rc, outputs = None, {}
    if a.seed_dispatch:
        job_id = SEED_JOB
        seed = workflow["jobs"][job_id]
        steps = {step["name"]: step for step in seed["steps"]}
        if condition(seed.get("if"), context, ws, True):
            write = steps[SEED_STEP]
            extra = {key: render(value, context) for key, value in write["env"].items()}
            gate_rc, gate_log = run_step("seed", write["run"], ws, extra)
            uploaded = upload_name(steps[SEED_UPLOAD], context, ws, gate_rc == 0, problems)
    else:
        sel_rc, sel_log = run_step("select", select["run"], selector, {})
        outputs = parse_outputs(work / "select-output")
        if sel_rc != a.expect_select_exit:
            problems.append(f"selector exit {sel_rc}, expected {a.expect_select_exit}")
        for needle in a.expect_select_output:
            if needle not in sel_log:
                problems.append(f"selector output lacks {needle!r}")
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
        uploaded = upload_name(upload, context, ws, gate_rc == 0, problems)
    elif not a.seed_dispatch:
        uploaded = upload_name(upload, context, ws, False, problems)
    if gate_rc is not None:
        for needle in a.expect_gate_output:
            if needle not in gate_log:
                problems.append(f"gate output lacks {needle!r}")
        if gate_rc != a.expect_gate_exit:
            problems.append(f"gate exit {gate_rc}, expected {a.expect_gate_exit}")
    rec_path = ws / "gate-record" / "gate-record.json"
    if gate_rc is not None or rec_path.exists() or a.expect_unresolved or a.expect_key or a.expect_no_key:
        if rec_path.exists():
            record = json.loads(rec_path.read_text())
            receipts = (temp / "candidate").glob(f"receipt-{lane}-{a.tip}-*")
            eligible = [d.name for d in receipts if d.is_dir()
                        and d.name.rsplit("-", 1)[1].isdigit()
                        and int(d.name.rsplit("-", 1)[1]) <= int(a.run_attempt)]
            want_receipt = max(eligible, key=lambda name: int(name.rsplit("-", 1)[1]), default=None)
            if record.get("candidate") != a.tip or record.get("lane") != lane:
                problems.append(f"record names {record.get('lane')} {record.get('candidate')}")
            if record.get("receipt") != want_receipt:
                problems.append(f"record judged {record.get('receipt')}, candidate is {want_receipt}")
        unresolved = (record or {}).get("unresolved")
        if a.expect_unresolved and (
            not isinstance(unresolved, dict)
            or bool(unresolved) != (a.expect_unresolved == "nonempty")
        ):
            problems.append(f"record unresolved {unresolved}, expected {a.expect_unresolved}")
        unresolved = unresolved or {}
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
        f"gate_exit={gate_rc} upload={uploaded or 'none'} record={json.dumps(record, sort_keys=True) if record else 'none'}"
    )
    (work / "verdict.txt").write_text(summary + "\n" + "\n".join(problems) + "\n")
    print(summary)
    for p in problems:
        print(f"  - {p}")
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
