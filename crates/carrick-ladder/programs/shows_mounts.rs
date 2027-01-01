#![no_std]
#![no_main]

//! What is mounted, as proc_pid_mountinfo(5) and proc_pid_mounts(5) show it. `/a` is a tree in memory, and so is `/a/in` inside of it. Docker mounts a few
//! things more than carrick, so this asks only about those that both have.
//!
//! **What the pages don't say:** that `/proc/mounts` is a link, and that both lists have the same order.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const STATFS: u64 = number(137, 43);
/// A container's root may have a long line on Linux: it names each layer of its image.
const ROOM: usize = 64 * 1024;

struct List {
    text: [u8; ROOM],
    len: usize,
}
impl List {
    #[track_caller]
    fn of(path: &CStr) -> List {
        let file = must(open(path, 0));
        let (mut text, mut len) = ([0; ROOM], 0);
        loop {
            let rest = &mut text[len..];
            let (to, room) = (rest.as_mut_ptr() as u64, rest.len() as u64);
            let more = must(call(READ, [file, to, room])) as usize;
            if more == 0 {
                break;
            }
            len += more
        }
        must(call(CLOSE, [file]));
        List { text, len }
    }
    fn rows(&self) -> impl Iterator<Item = &[u8]> + Clone {
        let rows = self.text[..self.len].split(|byte| *byte == b'\n');
        rows.filter(|row| !row.is_empty())
    }
}
fn part(row: &[u8], nth: usize) -> &[u8] {
    row.split(|byte| *byte == b' ').nth(nth).unwrap_or(b"?")
}
/// In `mountinfo` a few fields may be missing, and a lone `-` is behind them.
fn behind(row: &[u8], nth: usize) -> &[u8] {
    let mut parts = row.split(|byte| *byte == b' ');
    parts.find(|part| *part == b"-");
    parts.nth(nth).unwrap_or(b"?")
}
/// Words, a part of a list, and a newline.
fn say_text(words: &[u8], text: &[u8]) {
    let mut line = [b'\n'; 128];
    let (to, rest) = line.split_at_mut(words.len());
    to.copy_from_slice(words);
    rest[..text.len()].copy_from_slice(text);
    let len = words.len() + text.len() + 1;
    call(WRITE, [1, line.as_ptr() as u64, len as u64]);
}
fn parse(number: &[u8]) -> u64 {
    number
        .iter()
        .fold(0, |all, digit| all * 10 + u64::from(digit - b'0'))
}
/// 1 if the list names the device that `stat` has.
#[track_caller]
fn is_its_device(row: &[u8], path: &CStr) -> i64 {
    let mut numbers = part(row, 2).split(|byte| *byte == b':').map(parse);
    let (major, minor) = (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0));
    let device = major << 8 | minor & 0xff | (minor & !0xff) << 12;
    match Stat::of(AT_FDCWD, path, 0) {
        Ok(stat) => (stat.device == device).into(),
        Err(error) => error,
    }
}
/// How many of these options are in only one of the two: the list, and the flags of statfs(2).
#[track_caller]
fn differ(row: &[u8], path: &CStr) -> i64 {
    let mut its = [0u64; 15];
    must(call(
        STATFS,
        [path.as_ptr() as u64, its.as_mut_ptr() as u64],
    ));
    let words = part(row, 5).split(|byte| *byte == b',');
    let options: [(&[u8], u64); 6] = [
        (b"ro", 1),
        (b"nosuid", 2),
        (b"nodev", 4),
        (b"noexec", 8),
        (b"noatime", 0x400),
        (b"relatime", 0x1000),
    ];
    let wrong = options.iter().filter(|(word, flag)| {
        let is_there = words.clone().any(|its| its == *word);
        is_there != (its[10] & flag != 0)
    });
    wrong.count() as i64
}

pub fn main(_: Start) {
    let info = List::of(c"/proc/self/mountinfo");
    for path in [c"/", c"/proc", c"/dev", c"/dev/shm", c"/a", c"/a/in"] {
        let way = path.to_bytes();
        title(way);
        let mut all = info.rows().filter(|row| part(row, 4) == way);
        let Some(row) = all.next() else {
            title(b"  it isn't there");
            continue;
        };
        say(b"  others at the same place ", all.count() as i64);
        say(
            b"  its device is the one of stat ",
            is_its_device(row, path),
        );
        say(
            b"  options that statfs doesn't have, or only it ",
            differ(row, path),
        );
        say_text(b"  what it shows is from ", part(row, 3));
        let above = info.rows().find(|other| part(other, 0) == part(row, 1));
        say_text(
            b"  it's mounted in ",
            above.map_or(b"nothing", |row| part(row, 4)),
        );
        // A container's root is another file system in Docker than in carrick, and those two are mounted in another way.
        if way != b"/" {
            say_text(b"  kind ", behind(row, 0));
        }
        if way.starts_with(b"/a") || way == b"/dev/shm" {
            say_text(b"  how ", part(row, 5));
        }
    }

    title(b"the other list:");
    let mounts = List::of(c"/proc/self/mounts");
    let differ = info.rows().zip(mounts.rows()).filter(|(info, plain)| {
        part(info, 4) != part(plain, 1) || behind(info, 0) != part(plain, 2)
    });
    say(b"  rows with another place or kind ", differ.count() as i64);
    let more = mounts.rows().count().abs_diff(info.rows().count());
    say(b"  rows that only one has ", more as i64);
    let ends = mounts.rows().filter(|row| row.ends_with(b" 0 0")).count();
    say(
        b"  rows that don't end with two zeros ",
        (mounts.rows().count() - ends) as i64,
    );
    let by_link = List::of(c"/proc/mounts");
    say(
        b"  /proc/mounts is the same ",
        by_link.rows().eq(mounts.rows()).into(),
    );
    let mut way = [0u8; 64];
    let path = c"/proc/mounts".as_ptr() as u64;
    let len = must(call(
        READLINKAT,
        [AT_FDCWD, path, way.as_mut_ptr() as u64, 64],
    ));
    say_text(b"  where it leads ", &way[..len as usize]);

    title(b"what they look like:");
    for path in [c"/proc/self/mountinfo", c"/proc/self/mounts"] {
        match Stat::of(AT_FDCWD, path, 0) {
            Ok(stat) => {
                say(b"  rights ", (stat.mode & 0o7777).into());
                say(b"  size ", stat.size);
            }
            Err(error) => say(b"  stat ", error),
        }
    }
}
