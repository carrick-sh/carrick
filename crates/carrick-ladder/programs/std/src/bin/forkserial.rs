//! Serial `fork(2)`/`_exit`/`waitpid` storm: the fork primitive under repeated
//! child creation from one parent.
//!
//! The parent forks `n` children one at a time; each child `_exit(0)`s at
//! once and the parent reaps it before forking the next. Linux (`man 2 fork`,
//! `man 2 wait4`) gives every child exit status 0 and returns each child's own
//! pid from `waitpid`. Every child owns its page tables, and a storm must
//! recycle those of the children that are gone (`ltp-fork14` spawns 16k
//! children this way).
//!
//! `forkserial [n] [dirty]` — `n` defaults to 8. `dirty` makes the parent write
//! one private heap page between forks, the `ltp-fork14` shape (a COW split per
//! iteration).

use conformance_probes::{reap, report};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let forks: usize = args.iter().find_map(|arg| arg.parse().ok()).unwrap_or(8);
    let dirty = args.iter().any(|arg| arg == "dirty");
    let mut scratch = vec![0u8; 4096];

    let mut pids = Vec::with_capacity(forks);
    let mut children_exited_zero = true;
    let mut reaped_own_pid = true;
    for i in 0..forks {
        if dirty {
            // One private write per iteration: the parent's COW-armed page
            // splits after every fork, as fork14's parent does.
            unsafe { core::ptr::write_volatile(scratch.as_mut_ptr(), i as u8) };
        }
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::_exit(0) };
        }
        if pid < 0 {
            break;
        }
        let (reaped, status) = unsafe { reap(pid) };
        reaped_own_pid &= reaped == pid;
        children_exited_zero &= status == 0;
        pids.push(pid);
    }
    let next_differs = pids.windows(2).all(|two| two[0] != two[1]);

    report!(
        serial_forks = forks,
        dirty_parent = dirty,
        fork_succeeded = pids.len() == forks,
        children_exited_zero = children_exited_zero,
        reaped_each_child = reaped_own_pid,
        child_pids_distinct = next_differs,
    );
}
