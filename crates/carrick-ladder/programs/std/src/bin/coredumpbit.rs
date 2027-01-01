//! Which signal a child has ended by, as its parent hears it from `wait4`, for some that leave a core dump and some that don't.
//!
//! Whether the status also has the bit for a core dump (`WCOREDUMP`) isn't asked for the first kind: that depends on where the machine
//! sends its dumps, core(5). The other kind never has it.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    for (name, signal, dumps) in [
        ("SIGABRT", libc::SIGABRT, true),
        ("SIGSEGV", libc::SIGSEGV, true),
        ("SIGQUIT", libc::SIGQUIT, true),
        ("SIGTERM", libc::SIGTERM, false),
        ("SIGKILL", libc::SIGKILL, false),
    ] {
        let status = in_a_child(|| unsafe {
            // No dump of ours is left on the machine.
            must(libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0));
            if signal != libc::SIGKILL {
                // Rust's library has a handler for SIGSEGV.
                let default: libc::sigaction = core::mem::zeroed();
                must(libc::sigaction(signal, &default, core::ptr::null_mut()));
            }
            must(libc::raise(signal));
            99
        });
        let by_it = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == signal;
        println!("{name}={by_it} exited={}", libc::WIFEXITED(status));
        if !dumps {
            println!("{name}_dump={}", libc::WCOREDUMP(status));
        }
    }
}
