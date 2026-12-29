//! Execute-permission enforcement for anonymous `mmap(2)` / `mprotect(2)` pages.
//!
//! On Linux, an instruction fetch from a page mapped without `PROT_EXEC` raises
//! `SIGSEGV`, a `PROT_EXEC` page executes, and dropping `PROT_EXEC` with
//! `mprotect(2)` prevents execution even after the page has already been executed.
//! Each case runs in a forked child and the parent reports the child's exit shape.

use conformance_probes::{Child, must, report};

/// Fill the page with the architecture's one-instruction `ret` so a call to
/// offset 0 returns cleanly on the EXEC-permitted paths, then synchronize the
/// instruction cache on AArch64.
#[cfg(target_arch = "aarch64")]
unsafe fn fill_ret_and_sync(p: *mut u8, len: usize) {
    const RET: u32 = 0xd65f_03c0; // aarch64 `ret`
    let w = p as *mut u32;
    for i in 0..len / 4 {
        w.add(i).write(RET);
    }
    core::arch::asm!("dc cvau, {page}", page = in(reg) p, options(nostack, preserves_flags));
    core::arch::asm!("dsb ish", options(nostack, preserves_flags));
    core::arch::asm!("ic ivau, {page}", page = in(reg) p, options(nostack, preserves_flags));
    core::arch::asm!("dsb ish", options(nostack, preserves_flags));
    core::arch::asm!("isb", options(nostack, preserves_flags));
}

#[cfg(target_arch = "x86_64")]
unsafe fn fill_ret_and_sync(p: *mut u8, len: usize) {
    // x86-64 `ret` = 0xC3 (single byte): a call to offset 0 returns at once.
    for i in 0..len {
        p.add(i).write(0xC3);
    }
}

/// Run `prot`-mapped, optionally execute once before `mprotect`, optionally
/// `mprotect`, then jump. Returns the child's wait status. The child exits 0
/// iff the final jump returned (page executed).
unsafe fn child_exec(prot: i32, mprotect_to: Option<i32>, run_before_mprotect: bool) -> i32 {
    let pid = must(libc::fork());
    if pid == 0 {
        let len = 4096;
        let p = libc::mmap(
            core::ptr::null_mut(),
            len,
            prot,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            libc::_exit(2);
        }
        if prot & libc::PROT_WRITE == 0 {
            libc::_exit(3); // all our cases include WRITE for the deposit
        }
        fill_ret_and_sync(p as *mut u8, len);
        let f: extern "C" fn() = core::mem::transmute(p);
        if run_before_mprotect {
            // Execute once before mprotect so the CPU caches the executable translation.
            f();
        }
        if let Some(mp) = mprotect_to {
            if libc::mprotect(p, len, mp) != 0 {
                libc::_exit(4);
            }
        }
        f(); // Linux: faults SIGSEGV if the in-force prot lacks EXEC.
        libc::_exit(0); // reached only if the page executed.
    }
    Child::of(pid).ended()
}

fn sig_segv(st: i32) -> bool {
    libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGSEGV
}

/// The fetch path is usable only when the deposited `ret` executes and the
/// child exits cleanly. Setup failures are not evidence that execution was
/// permitted.
fn fetch_allowed(st: i32) -> bool {
    libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0
}

fn main() {
    unsafe {
        // Case 1: mmap PROT_READ|WRITE (no EXEC) -> jump must fault SIGSEGV.
        let rw = child_exec(libc::PROT_READ | libc::PROT_WRITE, None, false);
        // Case 2: mmap PROT_READ|WRITE|EXEC -> jump executes, child exits 0.
        let rwx = child_exec(
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            None,
            false,
        );
        // Case 3: mmap RWX, execute once, then mprotect to RW (drop EXEC) -> jump faults.
        let drop_exec = child_exec(
            libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
            Some(libc::PROT_READ | libc::PROT_WRITE),
            true,
        );
        // Case 4: mmap RW, then mprotect to RWX (add EXEC) -> jump executes.
        let add_exec = child_exec(
            libc::PROT_READ | libc::PROT_WRITE,
            Some(libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC),
            false,
        );
        // Case 5: mmap RW, then mprotect to PROT_EXEC alone -> mprotect(2) permits
        // execute-only pages and the jump executes.
        let exec_only = child_exec(
            libc::PROT_READ | libc::PROT_WRITE,
            Some(libc::PROT_EXEC),
            false,
        );

        report!(
            nonexec_mmap_faults = sig_segv(rw),
            exec_mmap_fetch_allowed = fetch_allowed(rwx),
            mprotect_drop_exec_faults = sig_segv(drop_exec),
            mprotect_add_exec_fetch_allowed = fetch_allowed(add_exec),
            mprotect_exec_only_fetch_allowed = fetch_allowed(exec_only),
        );
    }
}
