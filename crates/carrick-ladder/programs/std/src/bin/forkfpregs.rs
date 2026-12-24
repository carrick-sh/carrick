//! fork()/clone() must give the child (and preserve in the parent) the full
//! SIMD/FP register file (V0-V31, FPSR, FPCR). carrick's fork rebuilds a fresh
//! vCPU and restores only GPRs + system regs (VcpuSnapshot has no V-reg fields,
//! trap.rs:684/2020/2056), so vector state is zeroed across the clone — for BOTH
//! parent and child. Masked for ordinary libc fork() (AAPCS only callee-saves
//! V8-V15, handled by the wrapper), so we use a RAW clone svc with the V-set and
//! V-read in one asm block straddling the syscall, defeating that masking.
//!
//! x86-64 asks the same of XMM0 and XMM15. There a function keeps none of them.
//!
//! Linux: all true. Deterministic booleans.

use conformance_probes::{Child, must, report};
use core::arch::asm;

const LOW: u64 = 0xDEAD_BEEF;
const HIGH: u64 = 0x5678_1234;

/// Puts `LOW` into the first vector register and `HIGH` into a late one, and forks. The child writes to `w` what it
/// finds in the two, and ends with 0. The parent gets the child, and what it finds itself.
#[cfg(target_arch = "aarch64")]
unsafe fn fork_with_both(w: i32) -> (i32, u64, u64) {
    let child: i64;
    let low: u64;
    let high: u64;
    asm!(
        "dup v0.2d, {low}",
        "dup v20.2d, {high}",
        // raw clone(flags=SIGCHLD, child_stack=0, ...) == fork (COW stack).
        "mov x0, #17",
        "mov x1, #0",
        "mov x2, #0",
        "mov x3, #0",
        "mov x4, #0",
        "mov x8, #220",
        "svc #0",
        "cbnz x0, 20f",
        // ---- child ----
        "umov x9, v0.d[0]",
        "umov x10, v20.d[0]",
        "sub sp, sp, #16",
        "str x9, [sp]",
        "str x10, [sp, #8]",
        "mov w0, {w:w}",
        "mov x1, sp",
        "mov x2, #16",
        "mov x8, #64", // write
        "svc #0",
        "mov x0, #0",
        "mov x8, #93", // exit
        "svc #0",
        "10:",
        "b 10b",
        // ---- parent ----
        "20:",
        "umov {low}, v0.d[0]",
        "umov {high}, v20.d[0]",
        low = inout(reg) LOW => low,
        high = inout(reg) HIGH => high,
        w = in(reg) w,
        out("x0") child, out("x1") _, out("x2") _, out("x3") _, out("x4") _,
        out("x8") _, out("x9") _, out("x10") _, out("v0") _, out("v20") _,
    );
    (child as i32, low, high)
}

#[cfg(target_arch = "x86_64")]
unsafe fn fork_with_both(w: i32) -> (i32, u64, u64) {
    let child: i64;
    let low: u64;
    let high: u64;
    asm!(
        "movq xmm0, {low}",
        "movq xmm15, {high}",
        // The same clone.
        "mov edi, 17",
        "xor esi, esi",
        "xor edx, edx",
        "xor r10d, r10d",
        "xor r8d, r8d",
        "mov eax, 56",
        "syscall",
        "test rax, rax",
        "jnz 20f",
        // ---- child ----
        "sub rsp, 16",
        "movq [rsp], xmm0",
        "movq [rsp + 8], xmm15",
        "mov edi, {w:e}",
        "mov rsi, rsp",
        "mov edx, 16",
        "mov eax, 1", // write
        "syscall",
        "xor edi, edi",
        "mov eax, 60", // exit
        "syscall",
        "ud2",
        // ---- parent ----
        "20:",
        "movq {low}, xmm0",
        "movq {high}, xmm15",
        low = inout(reg) LOW => low,
        high = inout(reg) HIGH => high,
        w = in(reg) w,
        out("rax") child, out("rcx") _, out("rdx") _, out("rsi") _, out("rdi") _,
        out("r8") _, out("r10") _, out("r11") _, out("xmm0") _, out("xmm15") _,
    );
    (child as i32, low, high)
}

fn main() {
    unsafe {
        let mut fds = [0i32; 2];
        if libc::pipe(fds.as_mut_ptr()) != 0 {
            report!(setup_ok = false);
            return;
        }
        let (r, w) = (fds[0], fds[1]);
        let (child, parent_low, parent_high) = fork_with_both(w);
        let child = Child::of(child);

        must(libc::close(w));
        let mut found = [0u64; 2];
        let read = libc::read(r, found.as_mut_ptr().cast(), 16);
        let status = child.ended();

        report!(
            parent_low_ok = parent_low == LOW,
            parent_high_ok = parent_high == HIGH,
            child_low_preserved = read == 16 && found[0] == LOW,
            child_high_preserved = read == 16 && found[1] == HIGH,
            child_ended_well = status == 0,
        );
    }
}
