#!/usr/bin/env python3
"""Plants one mistake at a time for carrick-hvf tests and checks each fails."""
import pathlib
import subprocess
import sys

MUTATIONS = [
    (
        "lib",
        "cpu::tests::kick_to_a_dropped_cpu_does_not_hit_a_reused_handle",
        "crates/carrick-hvf/src/cpu.rs",
        "self.vm.kicks[self.place()].listen(None);",
        "",
    ),
    (
        "hvf",
        "the_guest_rings_and_stops",
        "crates/carrick-hvf/src/cpu.rs",
        "Ok(Call::Ring) => self.vm.bell.ring(self.seat.id()),",
        "Ok(Call::Ring) => {},",
    ),
    (
        "hvf",
        "a_kick_before_entry_runs_nothing",
        "crates/carrick-hvf/src/cpu.rs",
        "if self.vm.kicks[self.place()].taken() {",
        "if false {",
    ),
    (
        "hvf",
        "no_kick_is_lost_while_the_guest_works",
        "crates/carrick-hvf/src/cpu.rs",
        "let sent = unsafe { hv_vcpus_exit(&cpu, 1) };",
        "let sent = 0;",
    ),
    (
        "hvf",
        "no_kick_is_lost_while_the_guest_rings",
        "crates/carrick-hvf/src/cpu.rs",
        "let sent = unsafe { hv_vcpus_exit(&cpu, 1) };",
        "let sent = 0;",
    ),
    (
        "hvf",
        "no_kick_is_lost_while_the_guest_sleeps",
        "crates/carrick-hvf/src/cpu.rs",
        "let sent = unsafe { hv_vcpus_exit(&cpu, 1) };",
        "let sent = 0;",
    ),
    (
        "hvf",
        "an_interrupt_wakes_a_sleeping_cpu",
        "crates/carrick-hvf/src/vm.rs",
        "hv_gic_set_spi(HOST_INTERRUPT + cpu.0, true)",
        "0",
    ),
    (
        "hvf",
        "a_mapped_image_runs_code_and_a_write_to_it_stops_the_machine",
        "crates/carrick-hvf/src/vm.rs",
        "unsafe { show(at, image.mapping(), 0) }",
        "unsafe { show(at, image.mapping(), HV_MEMORY_WRITE) }",
    ),
    (
        "hvf",
        "a_freshly_loaded_kernel_runs",
        "crates/carrick-machine/src/loader.rs",
        "forget_old_code(ram, s);",
        "let _ = s;",
    ),
    (
        "hvf",
        "guest_and_host_read_one_clock",
        "crates/carrick-hvf/src/cpu.rs",
        "hv_vcpu_set_vtimer_offset(self.cpu, 0)",
        "hv_vcpu_set_vtimer_offset(self.cpu, 1_000_000)",
    ),
    (
        "hvf",
        "a_second_machine_is_refused_by_name",
        "crates/carrick-hvf/src/vm.rs",
        "BUSY | NO_RESOURCES => Err(CreateError::Busy),",
        "BUSY | NO_RESOURCES => Err(CreateError::Denied),",
    ),
    (
        "hvf",
        "what_cannot_work_is_refused_at_once",
        "crates/carrick-hvf/src/vm.rs",
        "max_ram: most_ram(reach),",
        "max_ram: 0,",
    ),
    (
        "hvf",
        "odd_drop_orders_free_the_machine",
        "crates/carrick-hvf/src/vm.rs",
        "hv_vm_destroy()",
        "0",
    ),
    (
        "hvf",
        "a_panicking_cpu_does_not_strand_the_others",
        "crates/carrick-machine/src/roster.rs",
        "self.roster.leave();",
        "",
    ),
]


def run_test(target, name, timeout=90):
    which = ["--lib"] if target == "lib" else ["--test", target]
    cmd = ["cargo", "test", "--locked", "-p", "carrick-hvf", *which, "--", "--exact", name]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "HUNG", f"HUNG ({timeout} s)"
    if res.returncode == 0:
        return "SURVIVED", "passed"
    for line in (res.stdout + "\n" + res.stderr).splitlines():
        if "panicked at" in line or "FAILED" in line:
            return "KILLED", line.strip()
    return "KILLED", f"exit {res.returncode}"


def main():
    only = set(sys.argv[1:])
    muts = [m for m in MUTATIONS if not only or m[1] in only]
    survived = 0
    for target, name, path, old, new in muts:
        file = pathlib.Path(path)
        orig = file.read_text()
        assert orig.count(old) == 1, f"{name}: {path} matched {orig.count(old)} times"
        try:
            file.write_text(orig.replace(old, new, 1))
            status, detail = run_test(target, name)
            print(f"{status:9} {name:62} {detail}", flush=True)
            if status == "SURVIVED":
                survived += 1
        finally:
            file.write_text(orig)
    sys.exit(1 if survived else 0)


if __name__ == "__main__":
    main()
