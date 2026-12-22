#!/usr/bin/env python3
"""Run planted-mistake checks for #4419 on a Mac (not committed to slice0/0.6-hvf).

Usage:
    python3 scripts/4419-mistakes.py          # run every mutation on an M4 (builds, signs, runs)
    python3 scripts/4419-mistakes.py --check  # verify every replacement matches uniquely, no cargo

Distinguishes:
    KILLED        test binary built and ran, then failed or aborted (non-zero exit)
    HUNG          test binary exceeded timeout while running
    SURVIVED      test binary passed despite the planted mistake
    BUILD_FAILED  mutation failed to compile (never counted as killed)
"""
import argparse
import os
import subprocess
import sys

TIMEOUT_SECS = 60

# (name, file, old, new, cargo_target_args, test_filter)
MUTATIONS = [
    (
        "exit_before_first_run_dropped",
        "crates/carrick-hvf/src/cpu.rs",
        "        // Before the first run: canceled with 0 instructions executed, then runs once.\n"
        "        exit();\n",
        "        // Before the first run: canceled with 0 instructions executed, then runs once.\n"
        "        // planted mistake: dropped exit()\n",
        ["--lib"],
        "cpu::tests::exit_before_and_between_runs_is_kept",
    ),
    (
        "exit_between_runs_dropped",
        "crates/carrick-hvf/src/cpu.rs",
        "        // Between runs: kept every time without executing an instruction.\n"
        "        for round in 0..100_000 {\n"
        "            exit();\n",
        "        // Between runs: kept every time without executing an instruction.\n"
        "        for round in 0..100_000 {\n"
        "            // planted mistake: dropped exit()\n",
        ["--lib"],
        "cpu::tests::exit_before_and_between_runs_is_kept",
    ),
    (
        "seat_check_removed",
        "crates/carrick-hvf/src/cpu.rs",
        "        if place >= vm.kicks.len() {\n"
        "            return Err(io::Error::new(\n"
        "                io::ErrorKind::InvalidInput,\n"
        '                format!("cpu seat {place} exceeds machine size {}", vm.kicks.len()),\n'
        "            ));\n"
        "        }\n",
        "        // planted mistake: seat bounds check removed\n",
        ["--test", "hvf"],
        "a_seat_past_the_machine_is_refused",
    ),
    (
        "map_image_writable",
        "crates/carrick-hvf/src/vm.rs",
        "            unsafe { show(at, image.mapping(), 0) }\n",
        "            unsafe { show(at, image.mapping(), HV_MEMORY_WRITE) }\n",
        ["--test", "hvf"],
        "images_mapped_while_a_cpu_runs_work",
    ),
    (
        "panic_does_not_kick_peers",
        "crates/carrick-machine/src/roster.rs",
        "        for other in (0..roster.cpus.get()).filter(|&other| other != id.0) {\n"
        "            vm.kick(CpuId(other));\n"
        "        }\n",
        "        // planted mistake: peer kicks removed on panic\n",
        ["--test", "hvf"],
        "a_panicking_cpu_ends_the_machine",
    ),
    (
        "interrupt_dropped",
        "crates/carrick-hvf/src/vm.rs",
        "        let raised = check(unsafe { hv_gic_set_spi(HOST_INTERRUPT + place as u32, true) });\n",
        "        let raised = check(hv_error_t::HV_SUCCESS as hv_return_t); let _ = place;\n",
        ["--test", "hvf"],
        "an_interrupt_wakes_a_sleeping_cpu",
    ),
    (
        "interrupt_wrong_cpu",
        "crates/carrick-hvf/src/vm.rs",
        "        let raised = check(unsafe { hv_gic_set_spi(HOST_INTERRUPT + place as u32, true) });\n",
        "        let wrong = (place as u32 + 1) % self.kicks.len() as u32;\n"
        "        let raised = check(unsafe { hv_gic_set_spi(HOST_INTERRUPT + wrong, true) });\n",
        ["--test", "hvf"],
        "an_interrupt_wakes_a_sleeping_cpu",
    ),
    (
        "mpidr_drops_aff1",
        "crates/carrick-hvf/src/cpu.rs",
        "        self.set_special(MPIDR_EL1, ALWAYS_SET | (id / 16) << 8 | (id % 16))?;\n",
        "        self.set_special(MPIDR_EL1, ALWAYS_SET | id)?;\n",
        ["--test", "hvf"],
        "an_interrupt_wakes_more_than_sixteen_cpus",
    ),
    (
        "check_cpu_skipped_in_interrupt",
        "crates/carrick-hvf/src/vm.rs",
        "    fn interrupt(&self, cpu: CpuId) {\n"
        "        let place = self.check_cpu(cpu);\n",
        "    fn interrupt(&self, cpu: CpuId) {\n"
        "        let place = cpu.0 as usize;\n"
        "        if place >= self.kicks.len() { return; }\n",
        ["--test", "hvf"],
        "what_cannot_work_is_refused_at_once",
    ),
    (
        "wrote_skips_icache",
        "crates/carrick-machine/src/ram.rs",
        "                    sys_icache_invalidate(start.as_ptr().cast(), len as usize);\n",
        "                    let _ = (start, len);\n",
        ["--test", "hvf"],
        "a_freshly_loaded_kernel_runs",
    ),
]


def run_test(target_args, test_filter):
    build = subprocess.run(
        ["cargo", "test", "--locked", "-p", "carrick-hvf", *target_args, "--no-run"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    if build.returncode != 0:
        return "BUILD_FAILED", build.stdout[-400:].strip().replace("\n", " | ")
    try:
        res = subprocess.run(
            [
                "cargo",
                "test",
                "--locked",
                "-p",
                "carrick-hvf",
                *target_args,
                "--",
                "--exact",
                test_filter,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=TIMEOUT_SECS,
        )
    except subprocess.TimeoutExpired:
        return "HUNG", f"exceeded {TIMEOUT_SECS}s"
    if res.returncode == 0:
        return "SURVIVED", ""
    # Extract the most informative failure line.
    detail = ""
    for line in res.stdout.splitlines():
        if any(
            tok in line
            for tok in ("panicked at", "aborting", "assertion", "test result:", "exit status")
        ):
            detail = line.strip()
            break
    return "KILLED", f"exit={res.returncode} {detail}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="only verify patches match uniquely")
    args = ap.parse_args()

    dirty = subprocess.run(["git", "diff", "--quiet"]).returncode != 0
    if dirty:
        sys.exit("working tree has uncommitted changes; aborting so restores stay exact")

    failed = 0
    for name, path, old, new, target_args, test_filter in MUTATIONS:
        with open(path, "r", encoding="utf-8") as f:
            original = f.read()
        count = original.count(old)
        if count != 1:
            print(f"BAD_PATCH {name:<34} {path}: matched {count} times (expected 1)")
            failed += 1
            continue
        if args.check:
            print(f"PATCH_OK  {name:<34} {path} -> {test_filter}")
            continue
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(original.replace(old, new, 1))
            verdict, detail = run_test(target_args, test_filter)
        finally:
            with open(path, "w", encoding="utf-8") as f:
                f.write(original)
        print(f"{verdict:<12} {name:<34} {detail}")
        if verdict != "KILLED":
            failed += 1

    if not args.check:
        still_dirty = subprocess.run(["git", "diff", "--quiet"]).returncode != 0
        if still_dirty:
            sys.exit("ERROR: working tree dirty after restore")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    main()
