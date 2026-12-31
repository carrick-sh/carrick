//! In which call a thread sleeps, for programs that let something happen just then. A file of its own, so that no other program's lines
//! move.
#![allow(dead_code)]

use crate::shared::*;

/// The call that proc_pid_syscall(5) names, of a thread. It may be about to begin it: [`sleeps_in`] is for all others. Whoever asks has to
/// be its parent or in its process. If the thread is just ending, there is an error.
fn named_in(process: u64, thread: u64) -> Result<Option<u64>, i64> {
    /// The path is written from its end, as the digits of a number come. This says where it begins now.
    fn before(path: &mut [u8; 64], from: usize, words: &[u8]) -> usize {
        let from = from - words.len();
        path[from..][..words.len()].copy_from_slice(words);
        from
    }
    fn number_before(path: &mut [u8; 64], mut from: usize, mut number: u64) -> usize {
        loop {
            from = before(path, from, &[b'0' + (number % 10) as u8]);
            number /= 10;
            if number == 0 {
                return from;
            }
        }
    }
    let mut path = [0u8; 64];
    let from = before(&mut path, 63, b"/syscall");
    let from = number_before(&mut path, from, thread);
    let from = before(&mut path, from, b"/task/");
    let from = number_before(&mut path, from, process);
    let from = before(&mut path, from, b"/proc/");
    let file = call(OPENAT, [0, path[from..].as_ptr() as u64, 0]);
    if file < 0 {
        return Err(file);
    }
    let mut line = [0u8; 128];
    let args = [file as u64, line.as_mut_ptr() as u64, line.len() as u64];
    let len = call(READ, args);
    call(CLOSE, [file as u64]);
    if len < 0 {
        return Err(len);
    }
    // "running", or the call's number and what it was given. -1 is a sleep that isn't in a call.
    let digits = line[..len as usize]
        .iter()
        .take_while(|byte| byte.is_ascii_digit());
    let digits = digits.map(|digit| u64::from(digit - b'0'));
    Ok(digits.fold(None, |number, digit| Some(number.unwrap_or(0) * 10 + digit)))
}

/// What a thread does just now, as a letter: proc_pid_stat(5). `T` is one that has stopped. Whoever has gone is an error.
///
/// [`named_in`] makes its path itself, so that no line of the programs that have it already moves.
pub fn state_of(process: u64, thread: u64) -> Result<u8, i64> {
    let mut path = [0u8; 64];
    let mut from = path.len() - 1;
    let mut before = |words: &[u8]| {
        from -= words.len();
        path[from..][..words.len()].copy_from_slice(words);
        from
    };
    before(b"/stat");
    for (number, words) in [(thread, &b"/task/"[..]), (process, b"/proc/")] {
        let mut rest = number;
        while rest != 0 {
            before(&[b'0' + (rest % 10) as u8]);
            rest /= 10;
        }
        before(words);
    }
    let file = call(OPENAT, [0, path[from..].as_ptr() as u64, 0]);
    if file < 0 {
        return Err(file);
    }
    let mut line = [0u8; 128];
    let args = [file as u64, line.as_mut_ptr() as u64, line.len() as u64];
    let len = call(READ, args);
    call(CLOSE, [file as u64]);
    if len < 0 {
        return Err(len);
    }
    // The name before it may have anything in it, but it ends with the last bracket.
    let name = line.iter().rposition(|byte| *byte == b')');
    Ok(name.and_then(|at| line.get(at + 2)).copied().unwrap_or(0))
}

/// The call in which this thread is asleep just now, if it is. Who may ask, and the errors, are as in [`named_in`].
///
/// Two files have to say it. proc_pid_syscall(5) names the call of any thread that has no CPU, also of one that lost it at the call's
/// beginning and has done nothing there yet. So a program on real Linux once closed a file before a `read` had taken it (#5649).
/// proc_pid_stat(5) says whether the thread sleeps, and is asked second: whoever has the call's name and sleeps after that sleeps in the
/// call. `D` is a parent that waits for its `vfork`.
///
/// `nobody_asks_by_hand_where_a_thread_sleeps` in `tests/facts.rs` finds a program that reads the first file by itself.
pub fn sleeps_in(process: u64, thread: u64) -> Result<Option<u64>, i64> {
    let named = named_in(process, thread)?;
    if named.is_none() {
        return Ok(None);
    }
    let sleeps = matches!(state_of(process, thread)?, b'S' | b'D');
    Ok(named.filter(|_| sleeps))
}
