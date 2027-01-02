#![no_std]
#![no_main]

//! `/proc/filesystems` as proc_filesystems(5) describes it. Prints only what is the same on every
//! Linux: the rights, that each line has the form `nodev\t<name>` or `\t<name>`, that no kind is
//! listed twice, that every kind named in `/proc/self/mounts` stands in `/proc/filesystems` once,
//! that a second read from the start says the same, and what opening it for writing answers.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const ROOM: usize = 64 * 1024;
const O_WRONLY: u64 = 1;
const SEEK_SET: u64 = 0;

struct Text {
    bytes: [u8; ROOM],
    len: usize,
}
impl Text {
    #[track_caller]
    fn read_fd(fd: u64) -> Text {
        let (mut bytes, mut len) = ([0u8; ROOM], 0usize);
        loop {
            let rest = &mut bytes[len..];
            if rest.is_empty() {
                break;
            }
            let more = must(call(
                READ,
                [fd, rest.as_mut_ptr() as u64, rest.len() as u64],
            )) as usize;
            if more == 0 {
                break;
            }
            len += more;
        }
        Text { bytes, len }
    }
    #[track_caller]
    fn of(path: &CStr) -> Text {
        let fd = must(open(path, 0));
        let text = Self::read_fd(fd);
        must(call(CLOSE, [fd]));
        text
    }
    fn slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
    fn lines(&self) -> impl Iterator<Item = &[u8]> + Clone {
        self.slice()
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
    }
}

/// Parses one line of `/proc/filesystems`: `nodev\t<name>` or `\t<name>`, returning `<name>`.
fn fs_kind(line: &[u8]) -> Option<&[u8]> {
    let name = if let Some(rest) = line.strip_prefix(b"nodev\t") {
        rest
    } else if let Some(rest) = line.strip_prefix(b"\t") {
        rest
    } else {
        return None;
    };
    if name.is_empty() || name.iter().any(|&b| b == b'\t' || b == b' ' || b == b'\r') {
        return None;
    }
    Some(name)
}

/// Third space-separated field of a `/proc/self/mounts` line.
fn mount_kind(row: &[u8]) -> Option<&[u8]> {
    row.split(|&b| b == b' ').nth(2).filter(|s| !s.is_empty())
}

fn main(_: Start) {
    let path = c"/proc/filesystems";

    // Rights and file type.
    let st = match Stat::of(AT_FDCWD, path, 0) {
        Ok(st) => st,
        Err(e) => {
            say(b"stat ", e);
            exit(1)
        }
    };
    say(b"mode ", (st.mode & 0o17_7777) as i64);
    say(b"size ", st.size as i64);

    // Read once, lseek(0), read again, and also compare against a fresh open.
    let fd = must(open(path, 0));
    let first = Text::read_fd(fd);
    let sought = call(LSEEK, [fd, 0, SEEK_SET]);
    say(b"lseek 0 ", sought);
    let second = Text::read_fd(fd);
    must(call(CLOSE, [fd]));
    let fresh = Text::of(path);

    say(b"non-empty ", (!first.slice().is_empty()).into());
    say(
        b"ends with newline ",
        (first.slice().last() == Some(&b'\n')).into(),
    );
    say(
        b"second read same ",
        (first.slice() == second.slice()).into(),
    );
    say(b"fresh open same ", (first.slice() == fresh.slice()).into());

    // Line format and uniqueness of filesystem kind names.
    let mut bad_lines: i64 = 0;
    let mut dup_kinds: i64 = 0;
    let mut total_kinds: i64 = 0;
    for (i, line) in first.lines().enumerate() {
        let Some(kind) = fs_kind(line) else {
            bad_lines += 1;
            continue;
        };
        total_kinds += 1;
        if first
            .lines()
            .take(i)
            .filter_map(fs_kind)
            .any(|prev| prev == kind)
        {
            dup_kinds += 1;
        }
    }
    say(b"has kinds ", (total_kinds > 0).into());
    say(b"bad lines ", bad_lines);
    say(b"duplicate kinds ", dup_kinds);

    // Every filesystem kind named in /proc/self/mounts appears in /proc/filesystems once.
    let mounts = Text::of(c"/proc/self/mounts");
    let mut missing_from_list: i64 = 0;
    let mut mounts_checked: i64 = 0;
    for row in mounts.lines() {
        if let Some(kind) = mount_kind(row) {
            mounts_checked += 1;
            let count = first
                .lines()
                .filter_map(fs_kind)
                .filter(|&k| k == kind)
                .count();
            if count != 1 {
                missing_from_list += 1;
            }
        }
    }
    say(b"mounts checked ", (mounts_checked > 0).into());
    say(b"mount kinds missing ", missing_from_list);

    // Opening for writing (as root in a container, open succeeds and write returns EIO).
    let wfd = open(path, O_WRONLY);
    if wfd >= 0 {
        say(b"open O_WRONLY ", 1);
        let b = b'x';
        say(b"write ", call(WRITE, [wfd as u64, &raw const b as u64, 1]));
        must(call(CLOSE, [wfd as u64]));
    } else {
        say(b"open O_WRONLY ", wfd);
    }
}
