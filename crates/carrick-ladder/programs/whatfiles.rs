#![no_std]
#![no_main]

//! What Linux says about a file: statx(2) and the stat family, getdents64(2), readlink(2), ioctl(2) and posix_fadvise(2). The pages
//! don't say which of two mistakes comes first, nor what a list does if its buffer is too small or has a hole in it.
//!
//! **What depends on how somebody stores files isn't here:** a folder's size and how many links it has, how many blocks a file takes, and
//! two of the three times. Docker answers those in its own way. On ZFS `statx` also has no time of the last read, and `fadvise64` minds a
//! place below 0. So nobody asks for these two.
//!
//! `whatfiles lists` asks `getdents64`, and `whatfiles others` asks the last three.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const STATX: u64 = number(332, 291);
/// statx(2)
const BASIC: u64 = 0x7ff;
/// No file has this number.
const MISSING: u64 = 99;

static mut MEMORY: Memory<{ 16 * PAGE }> = Memory([0; 16 * PAGE]);
/// There is a hole behind it.
fn memory() -> &'static mut [u8] {
    // SAFETY: this program has one thread, and each caller is done with it before it calls another.
    unsafe { &mut (*(&raw mut MEMORY)).0 }
}

/// statx(2), `struct statx`, as far as slice 3 fills it.
#[repr(C)]
struct Statx {
    mask: u32,
    block: u32,
    attributes: u64,
    links: u32,
    user: u32,
    group: u32,
    mode: u16,
    _gap: u16,
    inode: u64,
    size: u64,
    blocks: u64,
    known: u64,
    read: Time,
    born: Time,
    changed: Time,
    written: Time,
    which: [u32; 2],
    device: [u32; 2],
    _rest: [u64; 14],
}
#[repr(C)]
struct Time {
    seconds: i64,
    nanoseconds: u32,
    _gap: i32,
}
const _: () = assert!(size_of::<Statx>() == 256);
fn statx(folder: u64, path: u64, flags: u64, mask: u64, place: u64) -> i64 {
    call(STATX, [folder, path, flags, mask, place])
}
fn statx_of(path: &CStr, flags: u64) -> Result<Statx, i64> {
    // SAFETY: any bytes are numbers.
    let mut all = unsafe { core::mem::zeroed::<Statx>() };
    match statx(
        AT_FDCWD,
        path.as_ptr() as u64,
        flags,
        BASIC,
        &raw mut all as u64,
    ) {
        0 => Ok(all),
        error => Err(error),
    }
}
/// makedev(3): the two parts of a device's number.
fn device(parts: [u32; 2]) -> u64 {
    let [major, minor] = parts.map(u64::from);
    major << 8 | minor & 0xff | (minor & !0xff) << 12
}
/// Writes all bytes to stdout.
fn write_all(bytes: &[u8]) {
    let mut at = 0;
    while at < bytes.len() {
        let n = must(call(
            WRITE,
            [1, bytes[at..].as_ptr() as u64, (bytes.len() - at) as u64],
        )) as usize;
        at += n;
    }
}
/// Both say the same about all that both have, or the name of the first field that differs.
///
/// `read` (`atime`) is left out: on a real host it may be updated by another reader outside the
/// read-only bind mount, and on filesystems such as ZFS `statx` does not even fill `STATX_ATIME`.
fn disagree(stat: &Stat, all: &Statx) -> Option<&'static [u8]> {
    let time = |of: &Time| [of.seconds, of.nanoseconds.into()];
    let fields: [(&[u8], bool); 12] = [
        (b"device", stat.device == device(all.device)),
        (b"which", stat.which == device(all.which)),
        (b"inode", stat.inode == all.inode),
        (b"links", u64::from(stat.links) == all.links.into()),
        (b"mode", stat.mode == all.mode.into()),
        (b"user", stat.user == all.user),
        (b"group", stat.group == all.group),
        (b"size", stat.size as u64 == all.size),
        (b"blocks", stat.blocks as u64 == all.blocks),
        (b"block", u64::from(stat.block as u32) == all.block.into()),
        (b"written", stat.written == time(&all.written)),
        (b"changed", stat.changed == time(&all.changed)),
    ];
    for (name, same) in fields {
        if !same {
            return Some(name);
        }
    }
    None
}
/// Asks `statx`, and whether it says the same as another call has said.
fn statx_says(words: &[u8], [folder, path, flags]: [u64; 3], other: Result<Stat, i64>) {
    // SAFETY: any bytes are numbers.
    let mut all = unsafe { core::mem::zeroed::<Statx>() };
    let answer = statx(folder, path, flags, BASIC, &raw mut all as u64);
    say(words, answer);
    match (answer, other) {
        (0, Ok(other)) => match disagree(&other, &all) {
            None => say(b"    the same as `stat` says ", 1),
            Some(field) => {
                say(b"    the same as `stat` says ", 0);
                write_all(b"    differs in ");
                write_all(field);
                write_all(b"\n");
            }
        },
        _ => say(b"    the same as `stat` says ", 0),
    }
}
/// Five ways to ask about one thing: `stat`, `lstat`, `fstat`, `newfstatat` and `statx`. arm64 has only the last three, and there
/// `newfstatat` stands for the first two. Returns `Ok(None)` if all agree, or `Ok(Some(field))` naming the first differing field.
fn five_ways(path: &CStr) -> Result<Option<&'static [u8]>, i64> {
    let flags = [0, AT_SYMLINK_NOFOLLOW];
    let old = flags.map(|flag| {
        if cfg!(target_arch = "x86_64") {
            const STAT: u64 = 4;
            const LSTAT: u64 = 6;
            let n = if flag == 0 { STAT } else { LSTAT };
            Stat::filled(|place| call(n, [path.as_ptr() as u64, place]))
        } else {
            Stat::of(AT_FDCWD, path, flag)
        }
    });
    let opened = [
        must(open(path, O_PATH)),
        must(open(path, O_PATH | O_NOFOLLOW)),
    ];
    let mut diff = None;
    for ((flag, old), file) in flags.into_iter().zip(old).zip(opened) {
        let new = statx_of(path, flag)?;
        let old = old?;
        let by_at = Stat::of(AT_FDCWD, path, flag)?;
        let by_fd = Stat::opened(file)?;
        diff = diff
            .or_else(|| disagree(&old, &new))
            .or_else(|| disagree(&by_at, &new))
            .or_else(|| disagree(&by_fd, &new));
        must(call(CLOSE, [file]));
    }
    Ok(diff)
}

/// What is there, without following a link. It is there, or the program ends.
fn known(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(error) => {
            must(error);
            exit(1)
        }
    }
}

fn things() {
    for (words, path) in [
        (&b"a file"[..], c"/greeting"),
        (b"an empty file", c"/empty"),
        (b"a file that nobody may read", c"/private"),
        (b"somebody's file", c"/somebodys"),
        (b"a program that runs as its owner", c"/runs_as_its_owner"),
        (b"one of three names", c"/same/one"),
        (b"a folder", c"/same"),
        (b"a folder that nobody may enter", c"/tree/folder/folder"),
        (b"a link to a file", c"/links/file"),
        (b"a link to a folder", c"/links/folder"),
        (b"a long link", c"/links/long"),
    ] {
        title(words);
        let mut before = 0;
        for (words, flag) in [
            (&b"  itself"[..], AT_SYMLINK_NOFOLLOW),
            (b"  what it leads to", 0),
        ] {
            let stat = match Stat::of(AT_FDCWD, path, flag) {
                Ok(stat) => stat,
                Err(error) => return say(b"  nothing ", error),
            };
            // Only a link is another thing if one follows it.
            if stat.inode == before {
                continue;
            }
            before = stat.inode;
            title(words);
            say(b"    kind ", stat.kind());
            say(b"    rights ", (stat.mode & 0o7777).into());
            say(b"    user ", stat.user.into());
            say(b"    group ", stat.group.into());
            say(b"    device number ", stat.which as i64);
            if stat.kind() != 4 {
                say(b"    names ", stat.links as i64);
                say(b"    size ", stat.size);
            }
            say(b"    written ", stat.written[0]);
            say(b"    nanoseconds ", stat.written[1]);
        }
        match five_ways(path) {
            Ok(None) => say(b"  five ways to ask say the same ", 1),
            Ok(Some(field)) => {
                say(b"  five ways to ask say the same ", 0);
                write_all(b"  differs in ");
                write_all(field);
                write_all(b"\n");
            }
            Err(error) => say(b"  five ways to ask say the same ", error),
        }
    }
    let inode = |path| known(path).inode;
    title(b"which file it is");
    say(
        b"  three names, one file ",
        (inode(c"/same/one") == inode(c"/same/two")
            && inode(c"/same/one") == inode(c"/same/deeper/three"))
        .into(),
    );
    say(
        b"  two empty files are two ",
        (inode(c"/empty") != inode(c"/many/0000")).into(),
    );
    let device = |path| known(path).device;
    say(
        b"  a file, a folder and the root are on one device ",
        (device(c"/same/one") == device(c"/") && device(c"/same") == device(c"/")).into(),
    );
}
fn statx_itself() {
    let path = c"/greeting".as_ptr() as u64;
    let nothing = c"/there is nothing".as_ptr() as u64;
    let empty = c"".as_ptr() as u64;
    let place = memory().as_mut_ptr() as u64;
    title(b"statx: what it fills");
    match statx_of(c"/greeting", 0) {
        Err(error) => say(b"  an error ", error),
        Ok(all) => {
            const LAST_READ: u64 = 0x20;
            const BORN: u32 = 0x800;
            say(
                b"  everything that was asked for, but for when it was last read ",
                (u64::from(all.mask) & BASIC & !LAST_READ) as i64,
            );
            say(
                b"  if it says when it was made, that isn't in 1970 ",
                (all.mask & BORN == 0 || all.born.seconds != 0).into(),
            );
            say(
                b"  nothing in the gaps ",
                (all._gap == 0 && all._rest[2..].iter().all(|word| *word == 0)).into(),
            );
        }
    }
    title(b"statx: flags");
    for (words, flags) in [
        (&b"  AT_NO_AUTOMOUNT "[..], 0x800),
        (b"  AT_STATX_FORCE_SYNC ", 0x2000),
        (b"  AT_STATX_DONT_SYNC ", 0x4000),
    ] {
        statx_says(words, [AT_FDCWD, path, flags], Ok(known(c"/greeting")));
    }
    for (words, flags) in [
        (&b"  both of these "[..], 0x6000),
        (b"  a flag that nobody knows ", 1),
        (b"  AT_SYMLINK_FOLLOW, which is another call's ", 0x400),
    ] {
        say(words, statx(AT_FDCWD, path, flags, BASIC, place));
    }
    title(b"statx: the mask");
    for (words, mask) in [
        (&b"  nothing "[..], 0),
        (b"  only its size ", 0x200),
        (b"  every bit but the last ", 0x7fff_ffff),
        (b"  the last bit ", 0x8000_0000),
        (b"  a bit in the upper half ", HIGH),
    ] {
        say(words, statx(AT_FDCWD, path, 0, mask, place));
    }
    title(b"statx: two mistakes");
    say(
        b"  a wrong flag, and no such file ",
        statx(AT_FDCWD, nothing, 1, BASIC, place),
    );
    say(
        b"  the last bit, and no such file ",
        statx(AT_FDCWD, nothing, 0, 0x8000_0000, place),
    );
    say(
        b"  a wrong flag, and no text ",
        statx(AT_FDCWD, NOWHERE, 1, BASIC, place),
    );
    say(
        b"  no such file, and no place ",
        statx(AT_FDCWD, nothing, 0, BASIC, NOWHERE),
    );
    say(b"  no place ", statx(AT_FDCWD, path, 0, BASIC, NOWHERE));
    title(b"statx: an empty path");
    let file = must(open(c"/greeting", 0));
    say(b"  without a flag ", statx(file, empty, 0, BASIC, place));
    statx_says(
        b"  AT_EMPTY_PATH ",
        [file, empty, AT_EMPTY_PATH],
        Stat::opened(file),
    );
    statx_says(
        b"  and the folder where it is ",
        [AT_FDCWD, empty, AT_EMPTY_PATH],
        Stat::of(AT_FDCWD, c".", 0),
    );
    say(
        b"  and not open ",
        statx(MISSING, empty, AT_EMPTY_PATH, BASIC, place),
    );
    statx_says(
        b"  no text, and AT_EMPTY_PATH ",
        [file, 0, AT_EMPTY_PATH],
        Stat::opened(file),
    );
    must(call(CLOSE, [file]));
}

/// getdents64(2), `struct linux_dirent64`, without the name.
#[derive(Clone, Copy)]
struct Entry {
    inode: u64,
    next: i64,
    len: usize,
    kind: u8,
    /// Where its name begins in the buffer, and how long it is.
    name: (usize, usize),
}
/// The entry that begins here.
fn entry(bytes: &[u8], at: usize) -> Entry {
    let number = |from: usize| {
        let mut eight = [0; 8];
        eight.copy_from_slice(&bytes[at + from..][..8]);
        u64::from_le_bytes(eight)
    };
    let name = at + 19;
    let len = bytes[name..].iter().take_while(|byte| **byte != 0).count();
    Entry {
        inode: number(0),
        next: number(8) as i64,
        len: number(16) as u16 as usize,
        kind: bytes[at + 18],
        name: (name, len),
    }
}
fn list(folder: u64, place: u64, room: u64) -> i64 {
    call(GETDENTS64, [folder, place, room])
}
/// Goes through what is left of a folder. How many names there are, a sum of them that doesn't depend on their order, how many calls
/// it took, and whether each entry is as it should be.
struct Whole {
    names: i64,
    sum: u64,
    calls: i64,
    right: bool,
    error: i64,
}
fn whole(folder: u64, room: usize) -> Whole {
    let mut all = Whole {
        names: 0,
        sum: 0,
        calls: 0,
        right: true,
        error: 0,
    };
    loop {
        let bytes = &mut memory()[..room];
        bytes.fill(OLD);
        let got = list(folder, bytes.as_mut_ptr() as u64, room as u64);
        if got <= 0 {
            all.error = got;
            return all;
        }
        all.calls += 1;
        let mut at = 0;
        while at < got as usize {
            let one = entry(bytes, at);
            let name = &bytes[one.name.0..][..one.name.1];
            // The name, its zero, and at most seven bytes more.
            let least = 19 + one.name.1 + 1;
            all.right &= one.len == least.next_multiple_of(8) && one.inode != 0;
            all.names += 1;
            all.sum = all.sum.wrapping_add(sum(name));
            at += one.len;
        }
        all.right &= at == got as usize && bytes[at..].iter().all(|byte| *byte == OLD);
    }
}
/// FNV-1a: http://www.isthe.com/chongo/tech/comp/fnv.
fn sum(name: &[u8]) -> u64 {
    let step = |sum: u64, byte: &u8| (sum ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3);
    name.iter().fold(0xcbf2_9ce4_8422_2325, step)
}
/// What a folder says of these names: the kind of each, and its number. The folder stays open, and is at its end.
fn kinds(path: &CStr, names: &[(&[u8], &[u8], &CStr)]) -> u64 {
    title(path.to_bytes());
    let folder = must(open(path, O_DIRECTORY));
    let got = must(list(folder, memory().as_mut_ptr() as u64, 4096)) as usize;
    let mut found = [(0, 0, 0u64); 32];
    let mut at = 0;
    let mut count = 0;
    while at < got && count < found.len() {
        let one = entry(memory(), at);
        let name = &memory()[one.name.0..][..one.name.1];
        found[count] = (sum(name), one.kind, one.inode);
        count += 1;
        at += one.len;
    }
    // Not the number of `..`: where a file system lies over another one, that may be the lower one's.
    for &(words, name, path) in names {
        let its = found.iter().find(|its| its.0 == sum(name));
        say(words, its.map_or(-1, |its| its.1.into()));
        if path.is_empty() {
            continue;
        }
        let itself = known(path).inode;
        say(
            b"    its number is the file's ",
            its.map_or(-1, |its| (its.2 == itself).into()),
        );
    }
    folder
}
fn lists() {
    title(b"which kind each thing is, in its folder and by itself");
    let links = kinds(
        c"/links",
        &[
            (b"  file ", b"file", c"/links/file"),
            (b"  folder ", b"folder", c"/links/folder"),
            (b"  nothing ", b"nothing", c"/links/nothing"),
            (b"  chain ", b"chain", c"/links/chain"),
        ],
    );
    must(call(CLOSE, [links]));
    let folder = kinds(
        c"/same",
        &[
            (b"  . ", b".", c"/same"),
            (b"  .. ", b"..", c""),
            (b"  one ", b"one", c"/same/one"),
            (b"  two ", b"two", c"/same/two"),
            (b"  deeper ", b"deeper", c"/same/deeper"),
        ],
    );
    title(b"at the end of a folder");
    say(
        b"  once more ",
        list(folder, memory().as_mut_ptr() as u64, 4096),
    );
    say(
        b"  and without room ",
        list(folder, memory().as_mut_ptr() as u64, 0),
    );
    say(b"  and without a place ", list(folder, NOWHERE, 4096));

    title(b"whole folders, whatever the room");
    for (words, path) in [
        (&b"  an empty one"[..], c"/nobody_is_here"),
        (b"  one with odd names", c"/names"),
        (b"  one with 3000 names", c"/many"),
    ] {
        title(words);
        let folder = must(open(path, 0));
        let first = whole(folder, 32768);
        say(b"    names ", first.names);
        say(b"    a sum of them ", (first.sum >> 1) as i64);
        say(b"    all entries are right ", first.right.into());
        for room in [280, 1000, 4096, 65536] {
            must(call(LSEEK, [folder, 0, 0]));
            let again = whole(folder, room);
            say(b"    with room for ", room as i64);
            say(
                b"      the same names ",
                ((again.names, again.sum, again.error) == (first.names, first.sum, 0)
                    && again.right)
                    .into(),
            );
        }
        must(call(CLOSE, [folder]));
    }

    title(b"too little room for the next name");
    let folder = must(open(c"/nobody_is_here", 0));
    let place = memory().as_mut_ptr() as u64;
    for room in [0, 1, 23, 24, 25, 47, 48] {
        must(call(LSEEK, [folder, 0, 0]));
        say(b"  room ", room);
        say(b"    the answer ", list(folder, place, room as u64));
    }

    title(b"what one can't list");
    let file = must(open(c"/greeting", 0));
    say(b"  a file ", list(file, place, 4096));
    say(b"  a file, and no place ", list(file, NOWHERE, 4096));
    say(b"  not open ", list(MISSING, place, 4096));
    must(call(LSEEK, [folder, 0, 0]));
    say(b"  no place ", list(folder, NOWHERE, 4096));
    say(b"  no place and no room ", list(folder, NOWHERE, 0));
    say(
        b"  one may only read there ",
        list(folder, READ_ONLY.as_ptr() as u64, 256),
    );
    say(b"  and it begins where it was ", list(folder, place, 4096));

    title(b"a hole in the buffer: 24 bytes for one entry each");
    let end = memory().as_ptr_range().end as u64;
    for (words, before) in [
        (&b"  behind both "[..], 48),
        (b"  behind the first ", 24),
        (b"  behind the first and 8 bytes ", 32),
        (b"  inside the first ", 16),
    ] {
        must(call(LSEEK, [folder, 0, 0]));
        memory().fill(OLD);
        say(words, list(folder, end - before, 4096));
        say(b"    and once more ", list(folder, place, 4096));
    }
}
fn seeks() {
    title(b"seeks in a folder");
    let folder = must(open(c"/many", 0));
    let place = memory().as_mut_ptr() as u64;
    // From the beginning, and then from what each entry says about the next one.
    let got = must(list(folder, place, 4096)) as usize;
    let mut marks = [(0i64, 0u64); 8];
    let (mut at, mut before) = (0, 0);
    for mark in &mut marks {
        let one = entry(memory(), at);
        *mark = (before, sum(&memory()[one.name.0..][..one.name.1]));
        before = one.next;
        at += one.len;
    }
    let mut right = at < got;
    for (mark, name) in marks.into_iter().rev() {
        right &= call(LSEEK, [folder, mark as u64, 0]) == mark;
        must(list(folder, place, 4096));
        let one = entry(memory(), 0);
        right &= sum(&memory()[one.name.0..][..one.name.1]) == name;
    }
    say(b"  each mark leads to its name ", right.into());
    title(b"two descriptors of one opened folder");
    must(call(LSEEK, [folder, 0, 0]));
    let twin = must(call(DUP, [folder]));
    must(list(folder, place, 4096));
    let mark = must(call(LSEEK, [folder, 0, 1]));
    say(
        b"  both are at the same place ",
        is(call(LSEEK, [twin, 0, 1]), mark),
    );
    let other = must(open(c"/many", 0));
    say(
        b"  one that was opened anew isn't ",
        call(LSEEK, [other, 0, 1]),
    );
}

const FIONREAD: u64 = 0x541b;
fn others() {
    let place = memory().as_mut_ptr() as u64;
    let link = |path: &CStr, room| call(READLINKAT, [AT_FDCWD, path.as_ptr() as u64, place, room]);
    title(b"readlinkat");
    for (words, room) in [
        (&b"  where it leads, in bytes "[..], 4096),
        (b"  with room for just that ", 11),
        (b"  a byte less, and nobody hears ", 10),
    ] {
        memory().fill(OLD);
        say(words, link(c"/links/file", room));
        // Not even a zero behind it.
        say(b"    bytes that it has written ", changed(memory()));
    }
    say(b"  no room ", link(c"/links/file", 0));
    say(
        b"  no room, and no such file ",
        link(c"/there is nothing", 0),
    );
    say(b"  a room below 0 ", link(c"/links/file", u64::MAX));
    say(b"  a long one ", link(c"/links/long", 4096));
    say(b"  a file ", link(c"/greeting", 99));
    say(b"  a folder ", link(c"/same", 99));
    say(b"  a link, and a slash ", link(c"/links/folder/", 99));
    say(b"  a link behind a link ", link(c"/links/here/file", 99));
    say(b"  no such file ", link(c"/there is nothing", 99));
    say(b"  an empty path ", link(c"", 99));
    say(
        b"  no place ",
        call(
            READLINKAT,
            [AT_FDCWD, c"/links/file".as_ptr() as u64, NOWHERE, 99],
        ),
    );
    say(
        b"  no place, for a file ",
        call(
            READLINKAT,
            [AT_FDCWD, c"/greeting".as_ptr() as u64, NOWHERE, 99],
        ),
    );

    let file = must(open(c"/greeting", 0));
    let folder = must(open(c"/same", 0));
    let null = must(open(c"/dev/null", 0));
    let pipe = Pipe::new();
    pipe.offer(place);
    let all = [
        (&b"  a file "[..], file),
        (b"  a folder ", folder),
        (b"  the null device ", null),
        (b"  a pipe ", pipe.out()),
        (b"  not open ", MISSING),
    ];
    for (words, what) in [
        (&b"ioctl: TCGETS"[..], 0x5401),
        (b"ioctl: TIOCGWINSZ", 0x5413),
        (b"ioctl: FIONREAD", FIONREAD),
        (b"ioctl: FIONBIO", 0x5421),
        (b"ioctl: FIOCLEX", 0x5451),
        (b"ioctl: FIONCLEX", 0x5450),
        (b"ioctl: one that nobody knows", 0x1234_5678),
    ] {
        title(words);
        for (words, which) in all {
            memory()[..8].fill(0);
            let answer = call(IOCTL, [which, what, place]);
            say(words, answer);
            if what == FIONREAD && answer == 0 {
                say(b"    so many ", memory()[0].into());
            }
        }
    }
    must(call(LSEEK, [file, 5, 0]));
    memory()[..8].fill(0);
    must(call(IOCTL, [file, FIONREAD, place]));
    say(b"FIONREAD of a file, 5 bytes further ", memory()[0].into());
    say(
        b"FIONREAD, and no place ",
        call(IOCTL, [file, FIONREAD, NOWHERE]),
    );
    say(
        b"FIONBIO, and no place ",
        call(IOCTL, [file, 0x5421, NOWHERE]),
    );
    say(
        b"TCGETS of a file, and no place ",
        call(IOCTL, [file, 0x5401, NOWHERE]),
    );

    const FADVISE64: u64 = number(221, 223);
    title(b"fadvise64");
    for (words, which) in all {
        say(words, call(FADVISE64, [which, 0, 0, 0]));
    }
    title(b"fadvise64: each advice, for a file");
    for advice in 0..8 {
        say(b"  advice ", advice);
        say(b"    ", call(FADVISE64, [file, 0, 0, advice as u64]));
    }
    for (words, which, from, len, advice) in [
        (&b"  a length below 0 "[..], file, 0, u64::MAX, 0),
        (b"  behind the end ", file, 1 << 40, 1 << 40, 0),
        (b"  an unknown advice for a pipe ", pipe.out(), 0, 0, 77),
        (
            b"  a length below 0 for a pipe ",
            pipe.out(),
            0,
            u64::MAX,
            0,
        ),
        (b"  an unknown advice, and not open ", MISSING, 0, 0, 77),
    ] {
        say(words, call(FADVISE64, [which, from, len, advice]));
    }
}

fn main(start: Start) {
    match start.part {
        b"" => {
            things();
            statx_itself();
        }
        b"lists" => {
            lists();
            seeks();
        }
        b"others" => others(),
        _ => no_such_part(),
    }
}
