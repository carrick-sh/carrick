//! Waits until a thread sleeps, so that what comes next meets it there. A pause that is long enough only hopes for it.

use super::must;

/// How this thread is, as a letter: proc_pid_stat(5). `None` if it isn't there.
fn state(process: i32, thread: i32) -> Option<u8> {
    let path = format!("/proc/{process}/task/{thread}/stat\0");
    let mut line = [0u8; 256];
    // SAFETY: the path ends with a 0, and `line` has as much room as it says.
    let len = unsafe {
        let file = libc::open(path.as_ptr().cast(), libc::O_RDONLY);
        if file == -1 {
            return None;
        }
        let len = libc::read(file, line.as_mut_ptr().cast(), line.len());
        must(libc::close(file));
        usize::try_from(len).ok()?
    };
    // The name before it may have anything in it, but it ends with the last bracket.
    let name = line[..len].iter().rposition(|byte| *byte == b')')?;
    line.get(name + 2).copied()
}

/// Waits until this thread sleeps. It has said before that its next call is the one that waits, so that is where it sleeps.
///
/// If `refuses` listens, a thread also sleeps at the beginning of each call until that has heard it. It hears one call after the
/// other, and to look is a call of ours. So whoever sleeps at two looks in a row is behind that.
pub fn until_it_sleeps(process: i32, thread: i32) {
    loop {
        let twice = [state(process, thread), state(process, thread)];
        assert!(
            !twice.contains(&None) && !twice.contains(&Some(b'Z')),
            "it has ended"
        );
        if twice == [Some(b'S'); 2] {
            return;
        }
        std::thread::yield_now();
    }
}
