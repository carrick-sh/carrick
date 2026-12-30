#!/bin/sh
# Reports single-test timings for a CI run:
#   1. The 20 slowest single tests, with each test's share of its job's wall time.
#   2. Tests clearly slower than on `main` (>= 2x AND >= 5 s slower, same job name and machine kind).
#   3. Tests near their own limit (gathered from `::warning title=Close to its limit::` lines).
#
# This script warns and is NEVER red: it always exits 0, even if GitHub does not answer or tests are slow.
# At most 10 `::warning::` annotations are emitted per run; any extras are reported as a count.
#
# Usage:
#   scripts/test-times.sh [RUN_ID]
#   scripts/test-times.sh --baseline BASELINE_RUN_ID [RUN_ID]
#   scripts/test-times.sh --no-baseline [RUN_ID]
#   scripts/test-times.sh --from-dir DIR [--baseline-dir BASE_DIR]
set -eu
exec python3 - "$@" <<'PY'
# The Python of macOS is 3.9, and reads `str | None` only like this.
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SKIP_JOB_BASES = {
    "what",
    "limits",
    "documents",
    "lint",
    "mistakes-build",
    "mistakes",
    "miri",
}

TOP_N = 20
SLOWER_RATIO = 2.0
SLOWER_DELTA_SECS = 5.0
MAX_WARNINGS = 10
MAX_WORKERS = 8

TS_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s?")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
RUNNING_RE = re.compile(r"Running .*?\(target/[^)]*/deps/([A-Za-z0-9_.-]+)-[0-9a-f]{8,}\)")
DOCTEST_RE = re.compile(r"^\s*Doc-tests\s+(\S+)")
TEST_TIME_RE = re.compile(
    r"^test (.+?) \.\.\. (?:ok|FAILED) <([0-9]+(?:\.[0-9]+)?)s>$"
)
CLOSE_LIMIT_RE = re.compile(
    r"(?:::warning title=Close to its limit::|##\[warning\])"
    r"(.+?\btook\s+[0-9]+(?:\.[0-9]+)?\s+s,\s+and its limit is\s+[0-9]+(?:\.[0-9]+)?\s+s.*)$"
)
CLOSE_LIMIT_RAW_RE = re.compile(r"::warning title=Close to its limit::(.+)$")


def clean_line(line: str) -> str:
    line = line.rstrip("\r\n")
    line = TS_PREFIX_RE.sub("", line)
    line = ANSI_RE.sub("", line)
    return line


def job_base(name: str) -> str:
    return name.split(" (", 1)[0].strip()


def should_inspect_job(job: dict) -> bool:
    if job.get("conclusion") == "skipped":
        return False
    name = job.get("name") or ""
    if not name or job_base(name) in SKIP_JOB_BASES:
        return False
    return True


def parse_iso8601(ts: str | None) -> datetime.datetime | None:
    if not ts:
        return None
    try:
        if ts.endswith("Z"):
            ts = ts[:-1] + "+00:00"
        return datetime.datetime.fromisoformat(ts)
    except ValueError:
        return None


def job_wall_secs(job: dict) -> float | None:
    start = parse_iso8601(job.get("started_at"))
    end = parse_iso8601(job.get("completed_at"))
    if start is None or end is None:
        return None
    secs = (end - start).total_seconds()
    return max(0.0, secs)


def machine_key(job: dict) -> tuple[str, ...]:
    labels = job.get("labels")
    if isinstance(labels, list) and labels:
        return tuple(sorted(str(x) for x in labels))
    return ()


def parse_log_text(job_name: str, wall_secs: float | None, text: str):
    """Returns (tests_dict, close_limits_list).

    tests_dict maps (target, test_name) -> max_secs.
    close_limits_list holds unique warning messages in order.
    """
    tests: dict[tuple[str, str], float] = {}
    close_limits: list[str] = []
    seen_close: set[str] = set()
    target = ""

    for raw in text.splitlines():
        line = clean_line(raw)
        m_run = RUNNING_RE.search(line)
        if m_run:
            target = m_run.group(1)
            continue
        m_doc = DOCTEST_RE.match(line)
        if m_doc:
            target = f"doc:{m_doc.group(1)}"
            continue
        m_close = CLOSE_LIMIT_RE.search(line) or CLOSE_LIMIT_RAW_RE.search(line)
        if m_close:
            msg = m_close.group(1).strip()
            if msg and msg not in seen_close:
                seen_close.add(msg)
                close_limits.append(msg)
            continue
        m_test = TEST_TIME_RE.match(line)
        if m_test:
            name = m_test.group(1).strip()
            secs = float(m_test.group(2))
            key = (target, name)
            prev = tests.get(key)
            if prev is None or secs > prev:
                tests[key] = secs

    return tests, close_limits


def run_gh(args: list[str]) -> tuple[bool, str, str]:
    try:
        proc = subprocess.run(
            ["gh", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, "", str(exc)
    return proc.returncode == 0, proc.stdout, proc.stderr


def fetch_jobs_from_gh(repo: str, run_id: str) -> list[dict] | None:
    ok, out, _ = run_gh(
        [
            "api",
            "--paginate",
            f"repos/{repo}/actions/runs/{run_id}/jobs?per_page=100",
        ]
    )
    if not ok or not out.strip():
        return None
    # `gh api --paginate` may emit multiple concatenated JSON objects.
    jobs: list[dict] = []
    decoder = json.JSONDecoder()
    idx = 0
    length = len(out)
    while idx < length:
        while idx < length and out[idx].isspace():
            idx += 1
        if idx >= length:
            break
        obj, end = decoder.raw_decode(out, idx)
        idx = end
        if isinstance(obj, dict) and isinstance(obj.get("jobs"), list):
            jobs.extend(obj["jobs"])
    return jobs


def fetch_job_log_from_gh(repo: str, job_id: int) -> str | None:
    endpoint = f"repos/{repo}/actions/jobs/{job_id}/logs"
    ok, out, err = run_gh(["api", "--allow-escape-sequences", endpoint])
    if not ok and "unknown flag" in err:
        ok, out, _ = run_gh(["api", endpoint])
    if not ok:
        return None
    return out


def discover_main_baseline(repo: str, current_run_id: str) -> tuple[dict | None, bool]:
    """Returns (run_dict, is_exact_main_commit)."""
    ok_sha, sha_out, _ = run_gh(["api", f"repos/{repo}/commits/main", "--jq", ".sha"])
    main_sha = sha_out.strip() if ok_sha else ""

    ok_runs, runs_out, _ = run_gh(
        [
            "api",
            f"repos/{repo}/actions/workflows/checks.yml/runs?status=success&per_page=30",
        ]
    )
    if not ok_runs or not runs_out.strip():
        return None, False
    try:
        data = json.loads(runs_out)
    except json.JSONDecodeError:
        return None, False
    runs = data.get("workflow_runs") or []

    if main_sha:
        for run in runs:
            if str(run.get("id")) == str(current_run_id):
                continue
            if run.get("head_sha") == main_sha:
                return run, True

    for run in runs:
        if str(run.get("id")) == str(current_run_id):
            continue
        branch = run.get("head_branch") or ""
        if branch.startswith("batch/"):
            return run, False

    return None, False


def load_run_from_dir(directory: Path):
    jobs_path = directory / "jobs.json"
    data = json.loads(jobs_path.read_text(encoding="utf-8"))
    jobs = data["jobs"] if isinstance(data, dict) and "jobs" in data else data
    inspected = [j for j in jobs if should_inspect_job(j)]
    logs: dict[int, str] = {}
    missing = 0
    for job in inspected:
        jid = job["id"]
        p = directory / f"{jid}.log"
        if p.is_file():
            logs[jid] = p.read_text(encoding="utf-8", errors="replace")
        else:
            missing += 1
    return inspected, logs, missing


def load_run_from_gh(repo: str, run_id: str, only_names: set[str] | None = None):
    jobs = fetch_jobs_from_gh(repo, run_id)
    if jobs is None:
        return None, {}, 0
    inspected = [j for j in jobs if should_inspect_job(j)]
    if only_names is not None:
        inspected = [j for j in inspected if j.get("name") in only_names]
    logs: dict[int, str] = {}
    missing = 0

    def _fetch(job):
        return job["id"], fetch_job_log_from_gh(repo, job["id"])

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for jid, text in pool.map(_fetch, inspected):
            if text is None:
                missing += 1
            else:
                logs[jid] = text
    return inspected, logs, missing


def collect_run_data(jobs: list[dict], logs: dict[int, str]):
    """Collects per-job test timings, machine kinds, wall times, and near-limit warnings."""
    per_job_tests: dict[str, dict[tuple[str, str], float]] = {}
    per_job_wall: dict[str, float | None] = {}
    per_job_machine: dict[str, tuple[str, ...]] = {}
    close_limits: list[tuple[str, str]] = []

    for job in jobs:
        jid = job["id"]
        name = job["name"]
        wall = job_wall_secs(job)
        per_job_wall[name] = wall
        per_job_machine[name] = machine_key(job)
        text = logs.get(jid)
        if text is None:
            continue
        tests, limits = parse_log_text(name, wall, text)
        slot = per_job_tests.setdefault(name, {})
        for key, secs in tests.items():
            prev = slot.get(key)
            if prev is None or secs > prev:
                slot[key] = secs
        for msg in limits:
            close_limits.append((name, msg))

    return per_job_tests, per_job_wall, per_job_machine, close_limits


def format_target(target: str) -> str:
    return f"[{target}] " if target else ""


def emit_warnings(warnings: list[tuple[str, str]]):
    """Emits at most MAX_WARNINGS GitHub ::warning:: lines, summarizing extras as a count."""
    total = len(warnings)
    if total == 0:
        return
    if total <= MAX_WARNINGS:
        for title, body in warnings:
            print(f"::warning title={title}::{body}")
        return
    for title, body in warnings[: MAX_WARNINGS - 1]:
        print(f"::warning title={title}::{body}")
    omitted = total - (MAX_WARNINGS - 1)
    print(
        f"::warning title=More test timing warnings::{omitted} more warning(s) omitted; see full report above"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Report per-test timings for a CI run.")
    parser.add_argument("run_id", nargs="?", default=os.environ.get("GITHUB_RUN_ID", ""))
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "carrick-sh/carrick"))
    parser.add_argument("--baseline", default="", help="Explicit baseline run id")
    parser.add_argument("--no-baseline", action="store_true", help="Do not compare with main")
    parser.add_argument("--from-dir", default="", help="Read current run jobs.json and <id>.log from DIR")
    parser.add_argument("--baseline-dir", default="", help="Read baseline jobs.json and <id>.log from DIR")
    args = parser.parse_args()

    warnings_to_emit: list[tuple[str, str]] = []

    if args.from_dir:
        run_label = f"dir {args.from_dir}"
        cur_jobs, cur_logs, cur_missing = load_run_from_dir(Path(args.from_dir))
    else:
        if not args.run_id:
            print("::warning title=Test times::No run id given (GITHUB_RUN_ID unset), so no test times were reported")
            return 0
        run_label = f"run {args.run_id}"
        cur_jobs, cur_logs, cur_missing = load_run_from_gh(args.repo, args.run_id)
        if cur_jobs is None:
            print(
                f"::warning title=Test times::GitHub doesn't say what the jobs of run {args.run_id} were, so no test times were reported"
            )
            return 0

    cur_tests, cur_wall, cur_machine, close_limits = collect_run_data(cur_jobs, cur_logs)

    all_entries: list[tuple[float, str, str, str, float | None]] = []
    for job_name, tests in cur_tests.items():
        wall = cur_wall.get(job_name)
        for (target, test_name), secs in tests.items():
            all_entries.append((secs, job_name, target, test_name, wall))

    print(f"Per-test timing report for {run_label} ({len(all_entries)} timed tests across {len(cur_tests)} jobs)")
    if cur_missing:
        print(f"Note: could not read logs for {cur_missing} job(s).")

    # Load baseline if requested.
    base_heading = "Baseline on main"
    base_label = ""
    base_tests: dict[str, dict[tuple[str, str], float]] | None = None
    base_wall: dict[str, float | None] = {}
    base_machine: dict[str, tuple[str, ...]] = {}
    if args.baseline_dir:
        base_label = f"dir {args.baseline_dir}"
        b_jobs, b_logs, _ = load_run_from_dir(Path(args.baseline_dir))
        base_tests, base_wall, base_machine, _ = collect_run_data(b_jobs, b_logs)
    elif not args.no_baseline and not args.from_dir:
        base_run_id = args.baseline
        if base_run_id:
            base_label = f"run {base_run_id}"
        else:
            found, is_main = discover_main_baseline(args.repo, args.run_id)
            if found is not None:
                base_run_id = str(found["id"])
                branch = found.get("head_branch") or "main"
                sha = (found.get("head_sha") or "")[:10]
                base_label = f"run {base_run_id} ({branch}, {sha})"
                if not is_main:
                    base_heading = "Baseline (latest green batch run, not main's commit)"
        if base_run_id:
            wanted_names = {j["name"] for j in cur_jobs}
            b_jobs, b_logs, _ = load_run_from_gh(args.repo, base_run_id, only_names=wanted_names)
            if b_jobs is not None:
                base_tests, base_wall, base_machine, _ = collect_run_data(b_jobs, b_logs)

    has_baseline_timings = bool(
        base_tests is not None and any(base_tests.values())
    )
    if base_label and has_baseline_timings:
        print(f"{base_heading}: {base_label}")
    elif base_label:
        print(f"{base_heading}: {base_label} (no per-test timings recorded in baseline yet; not compared)")
    elif not args.no_baseline:
        print("Baseline on main: none found (not compared)")

    def lookup_baseline(job_name: str, target: str, test_name: str) -> tuple[float | None, str]:
        """Returns (baseline_secs, reason_if_none)."""
        if not has_baseline_timings or base_tests is None:
            return None, "not compared"
        if job_name not in base_tests:
            return None, "not compared (job not in baseline)"
        cm = cur_machine.get(job_name, ())
        bm = base_machine.get(job_name, ())
        if cm and bm and cm != bm:
            return None, "not compared (different machine)"
        job_map = base_tests[job_name]
        if (target, test_name) in job_map:
            return job_map[(target, test_name)], ""
        return None, "not compared (test not in baseline)"

    # 1. Top 20 slowest tests.
    print(f"\nTop {TOP_N} slowest tests:")
    if not all_entries:
        print("  (no per-test timings found in logs)")
    else:
        all_entries.sort(key=lambda item: (-item[0], item[1], item[2], item[3]))
        for rank, (secs, job_name, target, test_name, wall) in enumerate(all_entries[:TOP_N], 1):
            if wall is not None and wall > 0:
                share = f"{(secs / wall) * 100.0:.1f}% of {job_name} {wall:.0f}s"
            else:
                share = job_name
            base_secs, reason = lookup_baseline(job_name, target, test_name)
            if base_secs is not None:
                if base_secs > 0:
                    cmp_str = f" [main {base_secs:.2f}s, {secs / base_secs:.2f}x]"
                else:
                    cmp_str = f" [main {base_secs:.2f}s]"
            else:
                cmp_str = f" [{reason}]"
            print(f"  {rank:2d}. {secs:6.2f}s ({share}) {format_target(target)}{test_name}{cmp_str}")

    # 2. Tests clearly slower than on main.
    print(f"\nTests clearly slower than on main (>={SLOWER_RATIO:.1f}x and +{SLOWER_DELTA_SECS:.0f}s, normalized within each job):")
    print("  Note: runners under one label vary in speed; normalizing by the rest of the job cannot separate a slowdown across every test in a job from a slower runner.")
    slower: list[tuple[float, float, float, float, str, str, str, str]] = []
    uncompared_jobs: set[str] = set()
    uncompared_machine_jobs: set[str] = set()
    uncompared_tests = 0
    if not has_baseline_timings:
        print("  not compared (no main baseline with per-test timings)")
    else:
        # Per-job totals over matched tests so we can normalize for runner speed variance.
        job_matched_cur: dict[str, float] = {}
        job_matched_base: dict[str, float] = {}
        for secs, job_name, target, test_name, _ in all_entries:
            base_secs, _ = lookup_baseline(job_name, target, test_name)
            if base_secs is not None:
                job_matched_cur[job_name] = job_matched_cur.get(job_name, 0.0) + secs
                job_matched_base[job_name] = job_matched_base.get(job_name, 0.0) + base_secs

        for secs, job_name, target, test_name, wall in all_entries:
            base_secs, reason = lookup_baseline(job_name, target, test_name)
            if base_secs is None:
                uncompared_tests += 1
                if "different machine" in reason:
                    uncompared_machine_jobs.add(job_name)
                elif "job not in baseline" in reason:
                    uncompared_jobs.add(job_name)
                continue
            delta = secs - base_secs
            ratio = (secs / base_secs) if base_secs > 0 else float("inf")
            if delta < SLOWER_DELTA_SECS or (base_secs > 0 and ratio < SLOWER_RATIO):
                continue
            # Normalize by the speed of the other matched tests in the same job (when there are enough to measure).
            other_cur = job_matched_cur.get(job_name, 0.0) - secs
            other_base = job_matched_base.get(job_name, 0.0) - base_secs
            if other_base >= 5.0 and other_cur > 0.0:
                job_scale = max(1.0, other_cur / other_base)
                norm_ratio = ratio / job_scale
                if norm_ratio < SLOWER_RATIO:
                    continue
            b_wall = base_wall.get(job_name)
            if wall and wall > 0 and b_wall and b_wall > 0:
                share_note = f", job share {(base_secs / b_wall) * 100.0:.1f}% -> {(secs / wall) * 100.0:.1f}%"
            else:
                share_note = ""
            slower.append((delta, ratio, base_secs, secs, job_name, target, test_name, share_note))
        slower.sort(key=lambda item: (-item[0], item[4], item[5], item[6]))
        if not slower:
            print("  none")
        else:
            for delta, ratio, base_secs, secs, job_name, target, test_name, share_note in slower:
                ratio_s = f"{ratio:.1f}x" if base_secs > 0 else "new"
                line = (
                    f"+{delta:.1f}s ({ratio_s}, {base_secs:.1f}s -> {secs:.1f}s{share_note}) "
                    f"in {job_name} {format_target(target)}{test_name}"
                )
                print(f"  {line}")
                warnings_to_emit.append(("Slower than on main", line))
        if uncompared_jobs:
            print(f"  not compared (jobs not in baseline): {', '.join(sorted(uncompared_jobs))}")
        if uncompared_machine_jobs:
            print(
                f"  not compared (different machine kind): {', '.join(sorted(uncompared_machine_jobs))}"
            )
        if uncompared_tests:
            print(f"  not compared: {uncompared_tests} test(s) without a matching main baseline")

    # 3. Tests near their own limit.
    print("\nTests near their own limit:")
    if not close_limits:
        print("  none")
    else:
        for job_name, msg in close_limits:
            line = f"[{job_name}] {msg}"
            print(f"  {line}")
            warnings_to_emit.append(("Test close to its limit", line))

    emit_warnings(warnings_to_emit)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"::warning title=Test times::test-times.sh failed: {exc}")
        sys.exit(0)
PY
