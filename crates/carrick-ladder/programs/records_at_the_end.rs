#![no_std]
#![no_main]

//! `gettimeofday`, `waitid`, `statfs`, `getgroups` and `mincore` with a record that begins in the last page a program may have and ends
//! behind the user half (#5040).
//!
//! Where that half ends depends on the CPU and its page tables: 2^47 less a guard page on x86-64 with four levels (and on carrick
//! for both CPUs), 2^56 less a guard page on x86-64 with five levels (#5056), and 2^48 (or 2^52) on arm64. This program finds the
//! last mappable page on its machine, checks that the page right behind it is refused with ENOMEM, and asks each call for every
//! length that crosses that boundary.
//!
//! All work runs in a child with its own `mmap`ped stack, because on carrick (and on Linux without ASLR) the first stack sits in
//! that very page.

mod shared;
mod shared_signals;
use shared::*;
use shared_signals::clone_does;

const GETTIMEOFDAY: u64 = number(96, 169);
const STATFS: u64 = number(137, 43);
const GETGROUPS: u64 = number(115, 158);
const MINCORE: u64 = number(27, 232);

const P: u64 = PAGE as u64;
const NONE: u64 = 0;
const READ_WRITE: u64 = 3;
const PRIVATE: u64 = 0x2;
const FIXED: u64 = 0x10;
const ANONYMOUS: u64 = 0x20;
const NO_REPLACE: u64 = 0x10_0000;

const ECHILD: i64 = -10;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;

/// Sentinel when places in one range did not all get the same answer.
const MIXED: i64 = -999;

/// Exit code of each child that `waitid` waits for.
const CHILD_CODE: u64 = 0x47;
const P_ALL: u64 = 0;
const WEXITED: u64 = 4;
const CLD_EXITED: u32 = 1;

/// Candidate ends of the user half, highest first: the first address that no program may map.
///
/// On x86-64 Linux keeps the page below 2^47 (4-level) or 2^56 (5-level) unmappable. On arm64 the user half reaches 2^48 (or 2^52
/// with large virtual addresses); carrick ends at 2^47 less a guard page on both CPUs.
#[cfg(target_arch = "x86_64")]
const ENDS: &[u64] = &[(1 << 56) - P, (1 << 47) - P];
#[cfg(target_arch = "aarch64")]
const ENDS: &[u64] = &[
    1 << 52,
    (1 << 52) - P,
    1 << 48,
    (1 << 48) - P,
    (1 << 47) - P,
    1 << 39,
    (1 << 39) - P,
];

/// Longest record checked here: `siginfo_t` of `waitid` is 128 bytes.
const LONGEST: usize = 128;

struct Last {
    at: *mut u8,
}
impl Last {
    /// Maps the last page before the end of the user half, and checks that the page right behind it is refused with ENOMEM.
    #[track_caller]
    fn at_the_end() -> Last {
        for &end in ENDS {
            let at = end - P;
            let flags = PRIVATE | ANONYMOUS | FIXED;
            match call(MMAP, [at, P, READ_WRITE, flags, u64::MAX, 0]) {
                ENOMEM => continue,
                answer => {
                    let mapped = must(answer);
                    if mapped != at {
                        stop(b"  last page mapped elsewhere ", mapped as i64)
                    }
                    let behind = PRIVATE | ANONYMOUS | NO_REPLACE;
                    let next = call(MMAP, [end, P, NONE, behind, u64::MAX, 0]);
                    if next != ENOMEM {
                        stop(b"  the page behind the last is not ENOMEM ", next)
                    }
                    return Last { at: at as *mut u8 };
                }
            }
        }
        stop(b"  no last page could be mapped ", ENOMEM)
    }
    /// The address with `bytes` bytes in front of the end of the user half.
    fn with(&self, bytes: usize) -> u64 {
        self.at.wrapping_add(PAGE - bytes) as u64
    }
    /// Fills the tail of the last page that a record can touch.
    fn fill(&self, with: u8) {
        for n in (PAGE - LONGEST)..PAGE {
            // SAFETY: this page is ours alone, and nobody has a reference to it.
            unsafe { self.at.add(n).write_volatile(with) }
        }
    }
    /// Marks which of the last `bytes` bytes differ from `before`.
    fn changed(&self, bytes: usize, before: u8, changed: &mut [bool; LONGEST]) {
        for (n, one) in changed.iter_mut().enumerate().take(bytes) {
            // SAFETY: as above.
            *one |= unsafe { self.at.add(PAGE - bytes + n).read_volatile() } != before
        }
    }
    /// Reads a little-endian `u32` at `offset` inside a record starting `bytes` before the end.
    fn read_u32(&self, bytes: usize, offset: usize) -> u32 {
        let mut raw = [0u8; 4];
        for (i, byte) in raw.iter_mut().enumerate() {
            // SAFETY: `offset + 4 <= bytes <= PAGE`, inside our mapped page.
            *byte = unsafe { self.at.add(PAGE - bytes + offset + i).read_volatile() };
        }
        u32::from_le_bytes(raw)
    }
}

/// Nothing (`.`), some (`+`), or all (`*`) of the bytes that have a place were written.
fn sign_of(mut changed: impl Iterator<Item = bool> + Clone) -> u8 {
    if changed.clone().all(|one| one) {
        b'*'
    } else if changed.any(|one| one) {
        b'+'
    } else {
        b'.'
    }
}

/// Combines answers across a range: keeps the answer if all agree, otherwise [`MIXED`].
fn merge(current: Option<i64>, got: i64) -> Option<i64> {
    Some(match current {
        None => got,
        Some(same) if same == got => same,
        Some(_) => MIXED,
    })
}

/// Prints `prefix`, `signs`, a space, and `answer`.
fn say_signs(prefix: &[u8], signs: &[u8], answer: i64) {
    let mut words = [b' '; 80];
    let n = prefix.len();
    words[..n].copy_from_slice(prefix);
    words[n..n + signs.len()].copy_from_slice(signs);
    say(&words[..n + signs.len() + 1], answer)
}

fn a_child_that_ends() -> u64 {
    let child = fork();
    if child == 0 {
        exit(CHILD_CODE)
    }
    child
}

/// Checks whether no child remains, reaping any that `waitid` left behind.
/// Returns `answer` if gone, `1` if a child was still there, or a negative error from `wait4`.
fn has_gone(answer: i64) -> i64 {
    const ANY: u64 = u64::MAX;
    match call(WAIT4, [ANY]) {
        ECHILD => answer,
        child if child > 0 => 1,
        err => err,
    }
}

/// The six `u32` fields that Linux writes into `siginfo_t` for `waitid`:
/// `si_signo` (0..4), `si_errno` (4..8), `si_code` (8..12), padding (12..16),
/// `si_pid` (16..20), `si_uid` (20..24), `si_status` (24..28).
const WAITID_FIELDS: [usize; 6] = [0, 4, 8, 16, 20, 24];

/// Returns `b'0'..=b'6'` if exactly the first `k` whole fields of `WAITID_FIELDS` were written and no other byte in `0..bytes`
/// changed, or `b'?'` otherwise.
fn whole_waitid_numbers(bytes: usize, changed: &[bool; LONGEST]) -> u8 {
    for count in 0..=WAITID_FIELDS.len() {
        let matches = (0..bytes).all(|n| {
            let in_written = WAITID_FIELDS[..count]
                .iter()
                .any(|&start| n >= start && n < start + 4);
            changed[n] == in_written
        });
        if matches {
            return b'0' + count as u8;
        }
    }
    b'?'
}

fn ask_gettimeofday(last: &Last) {
    title(b"gettimeofday, 1 to 15 bytes in the last page");
    let mut low_signs = [b' '; 7];
    let mut high_signs = [b' '; 8];
    let mut low_answer = None;
    let mut high_answer = None;
    let mut first_eight_only = 0i64;
    let mut nothing_at_8_to_15 = 0i64;

    for there in 1..16 {
        let mut changed = [false; LONGEST];
        let mut place_answer = None;
        for before in [OLD, !OLD] {
            last.fill(before);
            let got = call(GETTIMEOFDAY, [last.with(there)]);
            place_answer = merge(place_answer, got);
            last.changed(there, before, &mut changed);
        }
        let place_answer = place_answer.unwrap_or(MIXED);
        let sign = if place_answer == MIXED {
            b'?'
        } else {
            sign_of((0..there).map(|n| changed[n]))
        };
        if there < 8 {
            low_signs[there - 1] = sign;
            low_answer = merge(low_answer, place_answer);
        } else {
            high_signs[there - 8] = sign;
            high_answer = merge(high_answer, place_answer);
            let only_8 = (0..8).all(|n| changed[n]) && (8..there).all(|n| !changed[n]);
            let none = (0..there).all(|n| !changed[n]);
            if only_8 {
                first_eight_only += 1;
            }
            if none {
                nothing_at_8_to_15 += 1;
            }
        }
    }

    say_signs(b"  1 to 7 ", &low_signs, low_answer.unwrap_or(MIXED));
    say_signs(b"  8 to 15 ", &high_signs, high_answer.unwrap_or(MIXED));
    say(b"    only the first 8 written ", first_eight_only);
    say(b"    nothing written ", nothing_at_8_to_15);
}

fn ask_waitid_short(last: &Last) {
    title(b"waitid, 1 to 27 bytes in the last page");
    let mut low_signs = [b' '; 3];
    let mut high_signs = [b' '; 24];
    let mut high_words = [b' '; 24];
    let mut low_answer = None;
    let mut high_answer = None;

    for there in 1..28 {
        let mut changed = [false; LONGEST];
        let mut place_answer = None;
        for before in [OLD, !OLD] {
            a_child_that_ends();
            last.fill(before);
            let got = has_gone(call(WAITID, [P_ALL, 0, last.with(there), WEXITED]));
            place_answer = merge(place_answer, got);
            last.changed(there, before, &mut changed);
        }
        let place_answer = place_answer.unwrap_or(MIXED);
        let sign = if place_answer == MIXED {
            b'?'
        } else {
            sign_of((0..there).map(|n| changed[n]))
        };
        if there < 4 {
            low_signs[there - 1] = sign;
            low_answer = merge(low_answer, place_answer);
        } else {
            high_signs[there - 4] = sign;
            high_words[there - 4] = if place_answer == MIXED {
                b'?'
            } else {
                whole_waitid_numbers(there, &changed)
            };
            high_answer = merge(high_answer, place_answer);
        }
    }

    say_signs(b"  1 to 3 ", &low_signs, low_answer.unwrap_or(MIXED));
    say_signs(b"  4 to 27 ", &high_signs, high_answer.unwrap_or(MIXED));
    say_signs(
        b"    whole numbers ",
        &high_words,
        high_answer.unwrap_or(MIXED),
    );
}

fn ask_waitid_long(last: &Last) {
    title(b"waitid, 28 to 127 bytes in the last page");
    let mut ok_and_gone = 0i64;
    let mut efault_and_gone = 0i64;
    let mut other = 0i64;
    let mut news_right = 0i64;
    let mut only_six_numbers = 0i64;
    let mut nothing_written = 0i64;
    let mut behind_28_written = 0i64;

    for there in 28..128 {
        let mut changed = [false; LONGEST];
        let mut place_answer = None;
        let mut place_news_right = true;
        for before in [OLD, !OLD] {
            let child = a_child_that_ends();
            last.fill(before);
            let got = has_gone(call(WAITID, [P_ALL, 0, last.with(there), WEXITED]));
            place_answer = merge(place_answer, got);
            let right = last.read_u32(there, 0) == SIGCHLD as u32
                && last.read_u32(there, 4) == 0
                && last.read_u32(there, 8) == CLD_EXITED
                && last.read_u32(there, 16) == child as u32
                && last.read_u32(there, 24) == CHILD_CODE as u32;
            place_news_right &= right;
            last.changed(there, before, &mut changed);
        }
        match place_answer {
            Some(0) => ok_and_gone += 1,
            Some(EFAULT) => efault_and_gone += 1,
            _ => other += 1,
        }
        if place_news_right {
            news_right += 1;
        }
        if whole_waitid_numbers(there, &changed) == b'6' {
            only_six_numbers += 1;
        }
        if (0..there).all(|n| !changed[n]) {
            nothing_written += 1;
        }
        if (28..there).any(|n| changed[n]) {
            behind_28_written += 1;
        }
    }

    say(b"  answered 0, and the child is gone ", ok_and_gone);
    say(
        b"  answered EFAULT, and the child is gone ",
        efault_and_gone,
    );
    say(b"  other answer, or child still there ", other);
    say(b"  what the child did is there ", news_right);
    say(b"  only the 6 numbers written ", only_six_numbers);
    say(b"  nothing written ", nothing_written);
    say(b"  written behind byte 28 ", behind_28_written);
}

/// Asks for a record of `size` bytes at each place where not all of it is in front of the end, and then where it just fits. The sum of
/// `written` is over all places in front of that.
fn ask(size: usize, last: &Last, asks: impl Fn(u64) -> i64) {
    let (mut answer, mut written) = (None, 0);
    let mut changed_with = |there: usize| {
        let mut changed = [false; LONGEST];
        let mut answer = None;
        for before in [OLD, !OLD] {
            last.fill(before);
            answer = merge(answer, asks(last.with(there)));
            last.changed(there, before, &mut changed);
        }
        let changed = changed.iter().filter(|one| **one).count() as i64;
        (answer.unwrap_or(MIXED), changed)
    };
    for there in 0..size {
        let (got, changed) = changed_with(there);
        answer = merge(answer, got);
        written += changed
    }
    say(b"  one byte too few, or more ", answer.unwrap_or(MIXED));
    say(b"    so many bytes are written ", written);
    let (got, changed) = changed_with(size);
    say(b"  exactly enough ", got);
    say(b"    so many bytes are written ", changed);
}

fn ask_statfs(last: &Last) {
    title(b"statfs");
    ask(120, last, |at| call(STATFS, [c"/".as_ptr() as u64, at]));
}

/// How much room there is, the program says too. So Linux could ask for all that before it writes the only group.
fn ask_getgroups(last: &Last) {
    title(b"getgroups, one group, and room for one");
    ask(4, last, |at| call(GETGROUPS, [1, at]));
    title(b"getgroups, one group, and room for eight");
    ask(4, last, |at| call(GETGROUPS, [8, at]));
}

/// A byte for each page. Behind the first four is a hole.
fn ask_mincore(last: &Last) {
    const PAGES: usize = 8;
    let flags = PRIVATE | ANONYMOUS;
    let len = PAGES as u64 * P;
    let new = must(call(MMAP, [0, len, READ_WRITE, flags, u64::MAX, 0]));
    title(b"mincore, eight pages");
    ask(PAGES, last, |at| call(MINCORE, [new, len, at]));
    must(call(MUNMAP, [new + 4 * P, P]));
    title(b"mincore, and a hole behind four pages");
    ask(PAGES, last, |at| call(MINCORE, [new, len, at]));
}

extern "C" fn ask_all(_: u64) {
    let last = Last::at_the_end();
    ask_gettimeofday(&last);
    ask_waitid_short(&last);
    ask_waitid_long(&last);
    ask_statfs(&last);
    ask_getgroups(&last);
    ask_mincore(&last);
    exit(0)
}

fn main(start: Start) {
    if !start.part.is_empty() {
        no_such_part()
    }
    let child = must(clone_does(SIGCHLD, [0, 0, 0], ask_all, 0));
    ended(child, 0)
}
