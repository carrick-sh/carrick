//! execve(2) signal-disposition reset. Linux semantics on exec:
//!   * caught handlers (sa_handler == real address) -> reset to SIG_DFL
//!   * SIG_IGN dispositions -> preserved
//!   * the blocked signal mask -> preserved
//!   * blocked pending signals -> preserved across the exec
//!   * the old alternate signal stack -> discarded. Rust's start sets up a new
//!     one if there is none, so stage2 compares it with the old one
//!
//! In the old carrick, the address of the old program's handler stayed in force, and the first signal made the new
//! program jump there.
//!
//! Single-binary probe with two stages: stage1 sets the dispositions up and
//! `execve`s itself with arg "stage2"; stage2 queries the new image's state and
//! prints booleans the harness diffs against real Linux line-for-line.

use conformance_probes::{errno, report};
use slice5::{
    block_signal, current_disposition, install_handler, install_ign, is_blocked, is_pending, must,
};
use std::env;
use std::ffi::CString;

#[path = "../slice5/mod.rs"]
mod slice5;

/// The old program's alternate stack is this long. Rust's start makes a smaller one.
const OLD_STACK: usize = 80 * 1024;

extern "C" fn caught_handler(_: i32) {
    // A REAL handler address — the bug was carrick leaking *this* address into
    // the new image's handler table after execve. Body is irrelevant; we never
    // invoke it (the signal is raised after stage2's exec, with default-disp).
}

unsafe fn arm_altstack(buf: &mut [u8]) -> bool {
    let ss = libc::stack_t {
        ss_sp: buf.as_mut_ptr() as *mut libc::c_void,
        ss_flags: 0,
        ss_size: buf.len(),
    };
    libc::sigaltstack(&ss, core::ptr::null_mut()) == 0
}

fn stage1(exe_arg: &str) {
    unsafe {
        // Caught SIGCHLD: the dash-handler class — must reset to SIG_DFL.
        let _ = install_handler(libc::SIGCHLD, caught_handler, 0);
        // Another caught (real handler address) on SIGUSR2 to double-check.
        let _ = install_handler(libc::SIGUSR2, caught_handler, 0);
        // SIG_IGN for SIGPIPE: must SURVIVE execve.
        let _ = install_ign(libc::SIGPIPE);

        // Alt signal stack. Leak the buf — execve replaces the address space
        // immediately, so this isn't a real leak. Linux discards this stack;
        // the Rust startup in stage2 installs a fresh one before `main`.
        let mut stack_buf: Vec<u8> = vec![0; OLD_STACK];
        let alt_armed = arm_altstack(&mut stack_buf);
        let old_stack = stack_buf.as_ptr() as usize;
        core::mem::forget(stack_buf);
        if !alt_armed {
            report!(stage1_altstack_armed = false);
            std::process::exit(2);
        }

        // Blocked mask: must SURVIVE. Then raise pending SIGUSR1 - blocked +
        // pending should also survive (Linux preserves the queued signal across
        // the exec for the new image to handle/unblock).
        let _ = block_signal(libc::SIGUSR1);
        must(libc::raise(libc::SIGUSR1));

        // execve self with stage2 arg.
        let path = CString::new(exe_arg).expect("argv[0]");
        let stage2_arg = CString::new("stage2").expect("stage2");
        let old_stack = CString::new(old_stack.to_string()).expect("a number");
        let argv: [*const libc::c_char; 4] = [
            path.as_ptr(),
            stage2_arg.as_ptr(),
            old_stack.as_ptr(),
            core::ptr::null(),
        ];
        let env = CString::new("CARRICK_EXECVE_MARK=1").expect("env");
        let envp: [*const libc::c_char; 2] = [env.as_ptr(), core::ptr::null()];
        libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
        // Only reached if execve fails.
        report!(stage1_execve_failed_errno = errno());
        std::process::exit(3);
    }
}

fn stage2(old_stack: usize) {
    unsafe {
        let sigchld_reset_to_dfl = current_disposition(libc::SIGCHLD) == libc::SIG_DFL;
        let sigusr2_reset_to_dfl = current_disposition(libc::SIGUSR2) == libc::SIG_DFL;
        let sigpipe_still_ign = current_disposition(libc::SIGPIPE) == libc::SIG_IGN;

        let mut alt: libc::stack_t = std::mem::zeroed();
        must(libc::sigaltstack(core::ptr::null(), &mut alt));
        // Rust's start asks first, and sets up a stack of its own only if there is none.
        let altstack_is_a_new_one = (alt.ss_sp as usize, alt.ss_size) != (old_stack, OLD_STACK);
        let altstack_size_is_nonzero = alt.ss_size != 0;
        let altstack_sp_is_nonnull = !alt.ss_sp.is_null();
        let altstack_flag_enabled = (alt.ss_flags & libc::SS_DISABLE) == 0;

        let sigusr1_mask_preserved = is_blocked(libc::SIGUSR1);
        let sigusr1_pending_preserved = is_pending(libc::SIGUSR1);

        report!(
            sigchld_reset_to_dfl = sigchld_reset_to_dfl,
            sigusr2_reset_to_dfl = sigusr2_reset_to_dfl,
            sigpipe_still_ign = sigpipe_still_ign,
            altstack_is_a_new_one = altstack_is_a_new_one,
            altstack_size_is_nonzero = altstack_size_is_nonzero,
            altstack_sp_is_nonnull = altstack_sp_is_nonnull,
            altstack_flag_enabled = altstack_flag_enabled,
            sigusr1_mask_preserved = sigusr1_mask_preserved,
            sigusr1_pending_preserved = sigusr1_pending_preserved,
        );
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let stage = args.get(1).map(String::as_str).unwrap_or("stage1");
    match stage {
        "stage1" => {
            let exe = args[0].as_str();
            stage1(exe);
        }
        "stage2" => {
            let old_stack = args.get(2).and_then(|old| old.parse().ok());
            stage2(old_stack.expect("where the old stack was"))
        }
        other => println!("unknown_stage={other}"),
    }
}
