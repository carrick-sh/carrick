#!/usr/bin/env python3

"""Run the checked Rust token helper and enforce exact escape-boundary paths.

The standalone proc_macro2 helper owns all Rust tokenization. This wrapper only
runs the locked/offline helper, validates its deterministic JSON interface,
applies exact PurePosixPath allowlists, and renders fail-closed diagnostics.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path, PurePosixPath


REPO_ROOT = Path(__file__).resolve().parents[2]
HELPER_MANIFEST = (
    REPO_ROOT / "scripts" / "tools" / "host-authority-escape-syntax" / "Cargo.toml"
)
HELPER_TARGET_DIR = REPO_ROOT / "target" / "host-authority-escape-syntax"
REPLACEMENT = (
    "add a named operation to the compiler host-authority catalog or route it "
    "through the typed host-capability facade"
)

RAW_SYSCALL_BOUNDARIES = frozenset(
    {
        PurePosixPath("crates/carrick-portable/src/lib.rs"),
        PurePosixPath("crates/carrick-vmm-kvm/src/kvm_aarch64_engine.rs"),
        PurePosixPath("crates/carrick-aarch64/src/engine.rs"),
        PurePosixPath("crates/carrick-host/src/netbsd_futex.rs"),
        PurePosixPath("crates/carrick-host-linux/src/epoll_mux.rs"),
        PurePosixPath("crates/carrick-host/src/shared_word.rs"),
        PurePosixPath("crates/carrick-vmm-nvmm/src/nvmm.rs"),
        # Guest-only static ELF exercises getdents64 directly; no host service.
        PurePosixPath(
            "crates/carrick-conformance-next/tests/fixtures/directory-copyout/src/main.rs"
        ),
        # Guest-only static ELF reads its own executable link; no host service.
        PurePosixPath(
            "crates/carrick-conformance-next/tests/fixtures/native-exe-lifecycle/src/main.rs"
        ),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-asyncsig/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-fork-raw/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-vfork-exec/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-vfork-exit/src/main.rs"),
    }
)

ASSEMBLY_BOUNDARIES = frozenset(
    {
        # #2521: publish written JIT bytes with DC CVAU / DSB ISH / IC IVAU /
        # ISB. MRS CTR_EL0 supplies the line strides and coherence bits for
        # this sequence.
        PurePosixPath("crates/carrick-host-jit/src/publish.rs"),
        PurePosixPath("crates/carrick-kernel-example/src/bin/kernel-syscall-floor/gateway.rs"),
        PurePosixPath("crates/carrick-runtime/src/vcpu_loop/native_probe.rs"),
        PurePosixPath("crates/carrick-runtime/tools/vdso_getrandom_blob.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-fpsignal/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-sigfpe/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-sigill/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-sigsegv-default/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-sigsegv-gp/src/main.rs"),
        PurePosixPath("crates/carrick-vmm-bhyve/fixtures/bhyve-sigsegv/src/main.rs"),
        # Guest-only static arm64 ELF (#3352): raw thread clone, futex and
        # exit SVCs in the guest under test; never a host process.
        PurePosixPath("crates/carrick-softcpu-aarch64-host/tests/fixtures/raw_clone_threads.rs"),
        PurePosixPath("crates/carrick-vmm-hvf/src/trap/sysreg.rs"),
        PurePosixPath("crates/carrick-vmm-kvm/src/guest_setup.rs"),
        PurePosixPath("crates/carrick-vmm-kvm/src/kvm.rs"),
        PurePosixPath("crates/carrick-el1/src/file.rs"),
        PurePosixPath("crates/carrick-el1-linux/src/entry.rs"),
        # Reviewed EL1 physical effects and exact live-root authentication;
        # matches the six-site N1 assembly receipt and Semgrep boundary list.
        PurePosixPath("crates/carrick-el1/src/fault.rs"),
        PurePosixPath("crates/carrick-el1-linux/src/mm_portal/production.rs"),
        PurePosixPath("crates/carrick-el1/src/sched/hw.rs"),
        PurePosixPath("crates/carrick-el1/src/sched/aarch64_context.rs"),
        # ARM EL1 TTBR0/HVC instructions moved intact into the ISA leaf.
        PurePosixPath("crates/carrick-el1/src/isa/aarch64.rs"),
        # Reviewed CPL0-only ISA leaves: stack/TSC instructions and named
        # UD2 fail-closed paths, with no host or Linux policy operation.
        PurePosixPath("crates/carrick-el1/src/isa/x86/context.rs"),
        # Guest-only native return restores authenticated XSAVE/GPR state
        # then SWAPGS/IRET; target_os=none excludes host execution.
        PurePosixPath("crates/carrick-el1/src/isa/x86/context_resume.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/interrupt.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/interrupts.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/mmu.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/transport.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/user_access.rs"),
        # Carrier common entry and return: saves/restores state, reads CR2/CR3,
        # issues privileged doorbells and halts; purely guest CPL0 CPU effects.
        PurePosixPath("crates/carrick-x86-carrier/src/entry.rs"),
        # CPL0 initial boot trampoline: IRET to EL0 and runner-ready completion
        # port notification; runs strictly inside guest CPL0 before execution starts.
        PurePosixPath("crates/carrick-x86-carrier/src/initial_boot.rs"),
        # Carrier FS/GS base MSR programming (RDMSR/WRMSR) for context switches.
        PurePosixPath("crates/carrick-x86-carrier/src/native_execution.rs"),
        # Native IRQ entry assembly stubs: saves/restores GPR and XSAVE state,
        # handles SWAPGS and IRET; handles vector without host operations.
        PurePosixPath("crates/carrick-x86-carrier/src/native_irq.rs"),
        # Root exit notification port I/O to publish termination to KVM carrier.
        PurePosixPath("crates/carrick-x86-cpl0/src/linux_personality.rs"),
        # Fixture error reporting: issues declared fatal port on invariant failure.
        PurePosixPath("crates/carrick-x86-cpl0/src/fixture_personality.rs"),
        # Native execution reads guest FS/GS MSRs and sleeps under the shared
        # scheduler's queue admission; neither instruction is a host crossing.
        PurePosixPath("crates/carrick-x86-cpl0/src/native_execution.rs"),
        # Two declared fork-stock port crossings carry typed request/settlement
        # records under stopped carrier custody, with graph/MM guards released.
        PurePosixPath("crates/carrick-x86-cpl0/src/native_process.rs"),
        PurePosixPath("crates/carrick-x86-cpl0/src/progress.rs"),
        PurePosixPath("crates/carrick-x86/src/cpl0_scheduler.rs"),
        PurePosixPath("crates/carrick-x86/src/interrupts.rs"),
        # CPL0-only KernelArch instruction leaves: CPU-local register, TLB,
        # IRQ and fail-closed traps; none issue host syscalls.
        PurePosixPath("crates/carrick-el1/src/isa/x86/context.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/interrupt.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/mmu.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/transport.rs"),
        PurePosixPath("crates/carrick-el1/src/isa/x86/user_access.rs"),
    }
)

EXPECTED_FIELDS = {"path", "line", "column", "kind", "detail"}
KIND_ORDER = {
    "libc_syscall": 0,
    "libc_dlopen": 1,
    "libc_dlsym": 2,
    "assembly": 3,
    "extern": 4,
}


class ScanError(RuntimeError):
    pass


def _helper_command(root: Path) -> list[str]:
    return [
        "cargo",
        "run",
        "--quiet",
        "--locked",
        "--offline",
        "--manifest-path",
        str(HELPER_MANIFEST),
        "--",
        "--format",
        "json",
        "--root",
        str(root),
    ]


def _run_helper(root: Path) -> list[dict[str, object]]:
    environment = os.environ.copy()
    environment["CARGO_NET_OFFLINE"] = "true"
    environment["CARGO_TARGET_DIR"] = str(HELPER_TARGET_DIR)
    try:
        completed = subprocess.run(
            _helper_command(root),
            cwd=REPO_ROOT,
            env=environment,
            text=True,
            capture_output=True,
        )
    except OSError as error:
        raise ScanError(f"cannot launch checked Rust token helper: {error}") from error
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "no diagnostic"
        raise ScanError(
            f"checked Rust token helper exited {completed.returncode}: {detail}"
        )

    rows: list[dict[str, object]] = []
    identities: set[tuple[object, ...]] = set()
    for line_number, line in enumerate(completed.stdout.splitlines(), 1):
        if not line:
            raise ScanError(f"helper emitted blank JSON line {line_number}")
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ScanError(f"helper emitted malformed JSON line {line_number}: {error}") from error
        if not isinstance(row, dict) or set(row) != EXPECTED_FIELDS:
            raise ScanError(f"helper JSON line {line_number} has wrong schema")
        path = row["path"]
        source_line = row["line"]
        column = row["column"]
        kind = row["kind"]
        detail = row["detail"]
        if not isinstance(path, str):
            raise ScanError(f"helper JSON line {line_number} has non-string path")
        relative = PurePosixPath(path)
        if (
            relative.is_absolute()
            or ".." in relative.parts
            or not relative.parts
            or relative.parts[0] != "crates"
            or relative.as_posix() != path
        ):
            raise ScanError(f"helper JSON line {line_number} has unsafe path: {path!r}")
        if (
            not isinstance(source_line, int)
            or isinstance(source_line, bool)
            or source_line < 1
            or not isinstance(column, int)
            or isinstance(column, bool)
            or column < 1
        ):
            raise ScanError(f"helper JSON line {line_number} has invalid location")
        if not isinstance(kind, str) or kind not in KIND_ORDER:
            raise ScanError(f"helper JSON line {line_number} has unknown kind: {kind!r}")
        if not isinstance(detail, str) or not detail:
            raise ScanError(f"helper JSON line {line_number} has invalid detail")
        identity = (path, KIND_ORDER[kind], source_line, column, detail)
        if identity in identities:
            raise ScanError(f"helper emitted duplicate finding on JSON line {line_number}")
        identities.add(identity)
        rows.append(row)

    ordering = [
        (
            row["path"],
            KIND_ORDER[str(row["kind"])],
            row["line"],
            row["column"],
            row["detail"],
        )
        for row in rows
    ]
    if ordering != sorted(ordering):
        raise ScanError("helper findings are not deterministically ordered")
    return rows


def _is_reviewed_boundary(path: PurePosixPath, kind: str) -> bool:
    if kind == "libc_syscall":
        return path in RAW_SYSCALL_BOUNDARIES
    if kind == "assembly":
        return path in ASSEMBLY_BOUNDARIES
    return False


def scan_tree(root: Path) -> list[str]:
    findings: list[str] = []
    for row in _run_helper(root):
        path = PurePosixPath(str(row["path"]))
        kind = str(row["kind"])
        if _is_reviewed_boundary(path, kind):
            continue
        findings.append(
            f"{path}:{row['line']}:{row['column']}: error: {row['detail']} "
            f"bypasses resolved review; {REPLACEMENT}"
        )
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    root = args.root.resolve()
    try:
        findings = scan_tree(root)
    except ScanError as error:
        print(f"error: host-authority escape scan failed closed: {error}", file=sys.stderr)
        return 2
    if findings:
        for finding in findings:
            print(finding, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
