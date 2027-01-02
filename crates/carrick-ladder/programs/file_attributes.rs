#![no_std]
#![no_main]

//! Extended attributes: setxattr(2), getxattr(2), listxattr(2), removexattr(2), each also with `l` and `f` in front, and xattr(7). In `/a`, a tree in memory,
//! and with `root` on the container's own root. With `another-user`, who may: a child becomes user 1000, asks and ends.
//!
//! **What the pages don't say:** which mistake comes first where there are two, what root of a container may set, in which order a list is, which times move,
//! and how a tree in memory counts them.
//!
//! One thread and no signal, and a child only with `another-user`. It makes its files in a folder of its own.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const SET: [u64; 3] = [number(188, 5), number(189, 6), number(190, 7)];
const GET: [u64; 3] = [number(191, 8), number(192, 9), number(193, 10)];
const LIST: [u64; 3] = [number(194, 11), number(195, 12), number(196, 13)];
const REMOVE: [u64; 3] = [number(197, 14), number(198, 15), number(199, 16)];
/// Which of the three: it follows a link, it takes the link itself, or it takes a descriptor.
const FOLLOWS: usize = 0;
const ITSELF: usize = 1;
const OPEN: usize = 2;
const CREATE: u64 = 1;
const REPLACE: u64 = 2;

const MKDIRAT: u64 = number(258, 34);
const MKNODAT: u64 = number(259, 33);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const RENAMEAT2: u64 = number(316, 276);
const FCHMODAT: u64 = number(268, 53);
const FCHOWNAT: u64 = number(260, 54);
const SETUID: u64 = number(105, 146);
const SETGID: u64 = number(106, 144);
const STATFS: u64 = number(137, 43);
const NANOSLEEP: u64 = number(35, 101);
const AT_REMOVEDIR: u64 = 0x200;
const NAME: &CStr = c"user.name";
/// As much as a value or a list may have.
const MOST: usize = 65536;

/// `struct vfs_cap_data`, version 2: capabilities(7). It allows cap_net_raw, and it's in effect.
const MAY_BE_RAW: [u8; 20] = [
    1, 0, 0, 2, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

fn at(text: &CStr) -> u64 {
    text.as_ptr() as u64
}
fn sets(path: &CStr, name: &CStr, value: &[u8], how: u64) -> i64 {
    sets_at(FOLLOWS, at(path), name, value, how)
}
fn sets_at(which: usize, file: u64, name: &CStr, value: &[u8], how: u64) -> i64 {
    let (from, len) = (value.as_ptr() as u64, value.len() as u64);
    call(SET[which], [file, at(name), from, len, how])
}
fn gets(path: &CStr, name: &CStr, room: usize) -> i64 {
    gets_at(FOLLOWS, at(path), name, room)
}
fn gets_at(which: usize, file: u64, name: &CStr, room: usize) -> i64 {
    let mut value = [OLD; 32];
    call(
        GET[which],
        [
            file,
            at(name),
            value.as_mut_ptr() as u64,
            room.min(32) as u64,
        ],
    )
}
fn removes(path: &CStr, name: &CStr) -> i64 {
    call(REMOVE[FOLLOWS], [at(path), at(name)])
}
fn lists(path: &CStr, room: u64) -> i64 {
    let mut names = [OLD; 32];
    call(
        LIST[FOLLOWS],
        [at(path), names.as_mut_ptr() as u64, room.min(32)],
    )
}
/// Each name that the list has, in its order.
fn says_all(path: &CStr) {
    let mut names = [0; 120];
    let len = must(call(
        LIST[ITSELF],
        [at(path), names.as_mut_ptr() as u64, names.len() as u64],
    ));
    for name in names[..len as usize].split_inclusive(|byte| *byte == 0) {
        let mut line = [b' '; 120];
        line[4..][..name.len() - 1].copy_from_slice(&name[..name.len() - 1]);
        title(&line[..3 + name.len()]);
    }
    say(b"    how long it is ", len as i64)
}
fn made(answer: i64) {
    must(answer);
}
fn pauses() {
    // So that two changes don't have the same time. Linux's clock for files goes on every few milliseconds.
    let time = [0u64, 30_000_000];
    must(call(NANOSLEEP, [&raw const time as u64]));
}

fn each_kind_and_name() {
    made(opens(open(c"file", O_CREAT | O_EXCL | O_RDWR)));
    made(call(MKDIRAT, [AT_FDCWD, at(c"folder"), 0o755]));
    made(call(SYMLINKAT, [at(c"file"), AT_FDCWD, at(c"link")]));
    made(call(MKNODAT, [AT_FDCWD, at(c"pipe"), 0o10644]));
    made(call(MKNODAT, [AT_FDCWD, at(c"device"), 0o20644, 0x103]));
    made(call(MKNODAT, [AT_FDCWD, at(c"socket"), 0o140644]));
    for (words, path) in [
        (&b"a file:"[..], c"file"),
        (b"a folder:", c"folder"),
        (b"a link itself:", c"link"),
        (b"a pipe with a name:", c"pipe"),
        (b"a device:", c"device"),
        (b"a socket:", c"socket"),
    ] {
        title(words);
        for (words, name) in [
            (&b"  user.name "[..], NAME),
            (b"  trusted.name ", c"trusted.name"),
            (b"  security.name ", c"security.name"),
            (b"  security.capability ", c"security.capability"),
            (b"  system.name ", c"system.name"),
            (b"  system.posix_acl_access ", c"system.posix_acl_access"),
            (b"  system.posix_acl_default ", c"system.posix_acl_default"),
            (b"  other.name ", c"other.name"),
            (b"  user ", c"user"),
            (b"  user. ", c"user."),
            (b"  trusted. ", c"trusted."),
            (b"  an empty name ", c""),
        ] {
            say(words, sets_at(ITSELF, at(path), name, b"value", 0));
            say(b"    get ", gets_at(ITSELF, at(path), name, 32));
            say(b"    remove ", call(REMOVE[ITSELF], [at(path), at(name)]));
        }
        says_all(path)
    }
    title(b"a capability that is well formed:");
    let raw = &MAY_BE_RAW;
    say(b"  set ", sets(c"file", c"security.capability", raw, 0));
    say(b"  get ", gets(c"file", c"security.capability", 32));
    says_all(c"file");
    say(
        b"  at a link ",
        sets_at(ITSELF, at(c"link"), c"security.capability", raw, 0),
    );
    let file = must(open(c"file", O_RDWR));
    say(b"  somebody writes ", call(WRITE, [file, at(c"x"), 1]));
    must(call(CLOSE, [file]));
    say(b"  get ", gets(c"file", c"security.capability", 32));
    say(b"  remove ", removes(c"file", c"security.capability"));
}
fn flags_and_lengths() {
    title(b"flags:");
    say(
        b"  replace what isn't there ",
        sets(c"file", NAME, b"1", REPLACE),
    );
    say(b"  create ", sets(c"file", NAME, b"1", CREATE));
    say(
        b"  create what is there ",
        sets(c"file", NAME, b"22", CREATE),
    );
    say(b"  get ", gets(c"file", NAME, 32));
    say(b"  replace ", sets(c"file", NAME, b"333", REPLACE));
    say(b"  both ", sets(c"file", NAME, b"4444", CREATE | REPLACE));
    say(b"  another flag ", sets(c"file", NAME, b"4444", 4));
    say(
        b"  one in the upper half ",
        sets(c"file", NAME, b"4444", HIGH),
    );
    say(b"  get ", gets(c"file", NAME, 32));
    title(b"room:");
    say(b"  none ", gets(c"file", NAME, 0));
    say(b"  too little ", gets(c"file", NAME, 3));
    say(b"  exactly ", gets(c"file", NAME, 4));
    say(b"  a list without ", lists(c"file", 0));
    say(b"  a list with too little ", lists(c"file", 9));
    say(b"  a list exactly ", lists(c"file", 10));
    say(
        b"  get, nowhere ",
        call(GET[FOLLOWS], [at(c"file"), at(NAME), NOWHERE, 32]),
    );
    say(
        b"  list, nowhere ",
        call(LIST[FOLLOWS], [at(c"file"), NOWHERE, 32]),
    );
    say(
        b"  get into more than there ever is ",
        call(
            GET[FOLLOWS],
            [at(c"file"), at(c"user.no"), NOWHERE, 1 << 40],
        ),
    );
    title(b"values:");
    say(b"  empty ", sets(c"file", NAME, b"", 0));
    say(b"  get ", gets(c"file", NAME, 32));
    let from =
        |from: u64, len: u64, how: u64| call(SET[FOLLOWS], [at(c"file"), at(NAME), from, len, how]);
    say(b"  none from nowhere ", from(0, 0, 0));
    say(b"  five from nowhere ", from(NOWHERE, 5, 0));
    say(
        b"  too long, from nowhere ",
        from(NOWHERE, MOST as u64 + 1, 0),
    );
    say(b"  remove ", removes(c"file", NAME));
    say(b"  remove again ", removes(c"file", NAME));
}
fn names_and_orders() {
    title(b"how long a name may be:");
    let mut name = [b'n'; 257];
    name[..5].copy_from_slice(b"user.");
    for len in [255, 256] {
        name[len] = 0;
        let it = CStr::from_bytes_until_nul(&name).expect("its end is there");
        say(b"  set ", sets(c"file", it, b"1", 0));
        say(b"  get ", gets(c"file", it, 32));
        say(b"  remove ", removes(c"file", it));
        name[len] = b'n';
    }
    title(b"two mistakes at once:");
    let long = [0u8; MOST + 1];
    let (no, other) = (c"no", c"other.name");
    say(b"  a flag and no name ", sets(c"file", c"", b"1", 4));
    say(b"  a flag and no file ", sets(no, NAME, b"1", 4));
    say(b"  a flag and too long ", sets(c"file", NAME, &long, 4));
    say(b"  no name and no file ", sets(no, c"", b"1", 0));
    say(b"  no name and too long ", sets(c"file", c"", &long, 0));
    say(b"  too long and no file ", sets(no, NAME, &long, 0));
    say(b"  another space and no file ", sets(no, other, b"1", 0));
    say(
        b"  another space and too long ",
        sets(c"file", other, &long, 0),
    );
    say(
        b"  a name from nowhere and no file ",
        call(SET[FOLLOWS], [at(no), NOWHERE, 0, 0, 0]),
    );
    say(
        b"  get, a name from nowhere and no file ",
        call(GET[FOLLOWS], [at(no), NOWHERE, 0, 0]),
    );
    say(b"  get, no name and no file ", gets(no, c"", 32));
    say(
        b"  a value from nowhere and no file ",
        call(SET[FOLLOWS], [at(no), at(NAME), NOWHERE, 5, 0]),
    );
    say(
        b"  a file from nowhere ",
        call(SET[FOLLOWS], [NOWHERE, at(NAME), 0, 0, 0]),
    );
    say(b"  an empty path ", sets(c"", NAME, b"1", 0));
}
fn lists_and_links() {
    title(b"the order of a list:");
    for name in [c"user.zz", c"user.aa", c"user.mm", c"user.b"] {
        made(sets(c"file", name, b"1", 0))
    }
    says_all(c"file");
    title(b"one is replaced, and another one goes and comes back:");
    made(sets(c"file", c"user.aa", b"another", 0));
    made(removes(c"file", c"user.mm"));
    made(sets(c"file", c"user.mm", b"1", 0));
    says_all(c"file");
    title(b"another name of the file:");
    made(call(
        LINKAT,
        [AT_FDCWD, at(c"file"), AT_FDCWD, at(c"second"), 0],
    ));
    made(call(
        RENAMEAT2,
        [AT_FDCWD, at(c"file"), AT_FDCWD, at(c"file2"), 0],
    ));
    made(removes(c"file2", c"user.zz"));
    say(b"  gone there ", gets(c"second", c"user.zz", 32));
    say(b"  get ", gets(c"second", c"user.aa", 32));
    made(call(UNLINKAT, [AT_FDCWD, at(c"second"), 0]));
    made(call(
        RENAMEAT2,
        [AT_FDCWD, at(c"file2"), AT_FDCWD, at(c"file"), 0],
    ));
    title(b"through a link:");
    say(b"  set ", sets(c"link", NAME, b"1", 0));
    say(b"  get from the file ", gets(c"file", NAME, 32));
    say(
        b"  get from the link ",
        gets_at(ITSELF, at(c"link"), NAME, 32),
    );
    says_all(c"link");
}
fn descriptors() {
    for (words, flags) in [
        (&b"a descriptor to read:"[..], 0),
        (b"a descriptor to write:", O_WRONLY),
        (b"only a place:", O_PATH),
        (b"a folder:", O_DIRECTORY),
    ] {
        title(words);
        let path = if flags == O_DIRECTORY {
            c"folder"
        } else {
            c"file"
        };
        let file = must(open(path, flags));
        say(b"  set ", sets_at(OPEN, file, NAME, b"12", 0));
        say(b"  get ", gets_at(OPEN, file, NAME, 32));
        say(b"  list ", call(LIST[OPEN], [file, 0, 0]));
        say(b"  remove ", call(REMOVE[OPEN], [file, at(NAME)]));
        must(call(CLOSE, [file]));
    }
    title(b"no descriptor:");
    say(b"  set ", sets_at(OPEN, 99, NAME, b"12", 0));
    say(b"  a flag too ", sets_at(OPEN, 99, NAME, b"12", 4));
    say(b"  no name too ", sets_at(OPEN, 99, c"", b"12", 0));
    say(b"  get ", gets_at(OPEN, 99, NAME, 32));
    say(b"  get, no name too ", gets_at(OPEN, 99, c"", 32));
    title(b"a pipe:");
    let mut ends = [0u32; 2];
    must(call(PIPE2, [&raw mut ends as u64, 0]));
    let pipe = ends[1].into();
    say(b"  set ", sets_at(OPEN, pipe, NAME, b"12", 0));
    say(b"  get ", gets_at(OPEN, pipe, NAME, 32));
    say(b"  list ", call(LIST[OPEN], [pipe, 0, 0]));
}
fn times() {
    /// The time of the last write, and that of the last change, moves with this.
    fn moves(words: &[u8], does: impl FnOnce()) {
        let look = || match Stat::of(AT_FDCWD, c"file", 0) {
            Ok(stat) => (stat.written, stat.changed),
            Err(error) => stop(b"  a stat has answered ", error),
        };
        let before = look();
        pauses();
        does();
        let after = look();
        title(words);
        say(b"    written ", (before.0 != after.0).into());
        say(b"    changed ", (before.1 != after.1).into());
    }
    title(b"which times move:");
    // On the container's root the first change may copy the file.
    made(sets(c"file", NAME, b"0", 0));
    moves(b"  set", || made(sets(c"file", NAME, b"1", 0)));
    moves(b"  the same again", || made(sets(c"file", NAME, b"1", 0)));
    moves(b"  a refused one", || {
        sets(c"file", NAME, b"1", CREATE);
    });
    moves(b"  get", || {
        gets(c"file", NAME, 32);
    });
    moves(b"  remove", || made(removes(c"file", NAME)));
    moves(b"  remove nothing", || {
        removes(c"file", NAME);
    });
}

/// User 1000 has no right of root's.
fn who_may() {
    const USER: u64 = 1000;
    const IS_A_FOLDER: u64 = 1 << 32;
    let files = [
        (&b"  root's, 644:"[..], c"u/root644", 0, 0o644),
        (b"  root's, 600:", c"u/root600", 0, 0o600),
        (b"  its own, 400:", c"u/own400", USER, 0o400),
        (b"  its own, 200:", c"u/own200", USER, 0o200),
        (
            b"  root's folder, 777:",
            c"u/folder",
            0,
            IS_A_FOLDER | 0o777,
        ),
        (
            b"  root's sticky folder:",
            c"u/sticky",
            0,
            IS_A_FOLDER | 0o1777,
        ),
        (
            b"  its own sticky folder:",
            c"u/own_sticky",
            USER,
            IS_A_FOLDER | 0o1777,
        ),
        (
            b"  a folder that nobody may go into:",
            c"u/shut/f",
            0,
            0o644,
        ),
    ];
    made(call(MKDIRAT, [AT_FDCWD, at(c"u"), 0o755]));
    made(call(MKDIRAT, [AT_FDCWD, at(c"u/shut"), 0o700]));
    for (_, path, user, mode) in files {
        if mode & IS_A_FOLDER == 0 {
            made(opens(open(path, O_CREAT | O_EXCL | O_RDWR)))
        } else {
            made(call(MKDIRAT, [AT_FDCWD, at(path), 0o700]))
        }
        made(sets(path, NAME, b"1", 0));
        made(call(FCHOWNAT, [AT_FDCWD, at(path), user, user, 0]));
        made(call(FCHMODAT, [AT_FDCWD, at(path), mode & 0o7777]));
    }
    title(b"root, in another one's sticky folder:");
    say(b"  set ", sets(c"u/own_sticky", NAME, b"1", 0));
    made(sets(c"u/root600", c"security.capability", &MAY_BE_RAW, 0));
    title(b"another user:");
    let child = fork();
    if child == 0 {
        must(call(SETGID, [USER]));
        must(call(SETUID, [USER]));
        for (words, path, _, _) in files {
            title(words);
            say(b"    get ", gets(path, NAME, 32));
            say(b"    get what isn't there ", gets(path, c"user.no", 32));
            say(
                b"    get a capability ",
                gets(path, c"security.capability", 32),
            );
            say(b"    list ", lists(path, 0));
            say(b"    set ", sets(path, NAME, b"22", 0));
            say(
                b"    create what is there ",
                sets(path, NAME, b"22", CREATE),
            );
            say(b"    remove ", removes(path, NAME));
            say(b"    trusted ", sets(path, c"trusted.name", b"1", 0));
            say(
                b"    a capability ",
                sets(path, c"security.capability", &MAY_BE_RAW, 0),
            );
        }
        exit(0)
    }
    ended(child, 0)
}

/// A tree in memory takes files for them.
fn how_they_count() {
    fn free() -> i64 {
        // `struct statfs`: statfs(2). The seventh number says how many files may still come.
        let mut about = [0i64; 15];
        must(call(STATFS, [at(c"/a"), about.as_mut_ptr() as u64]));
        about[6]
    }
    let long = [7u8; MOST];
    title(b"files that are free, fewer than before:");
    let all = free();
    let fewer = |words: &[u8]| say(words, all - free());
    for (words, len) in [
        (&b"  a value of 10 "[..], 10),
        (b"  of 1000 ", 1000),
        (b"  of 3000 ", 3000),
        (b"  of 65536 ", MOST),
        (b"  of 10 again ", 10),
    ] {
        made(sets(c"file", NAME, &long[..len], 0));
        fewer(words)
    }
    made(removes(c"file", NAME));
    fewer(b"  none ");
    title(b"300 names of 255 bytes:");
    made(call(MKDIRAT, [AT_FDCWD, at(c"many"), 0o755]));
    let mut name = [b'n'; 256];
    name[..5].copy_from_slice(b"user.");
    name[255] = 0;
    for n in 0..300 {
        for (place, tens) in [(5, 100), (6, 10), (7, 1)] {
            name[place] = b'0' + (n / tens % 10) as u8
        }
        let it = CStr::from_bytes_until_nul(&name).expect("its end is there");
        made(sets(c"many", it, b"1", 0));
        // 256 of them, each with its zero, are exactly as much as a list may have.
        if n == 255 {
            say(b"  a list of 256 ", lists(c"many", 0))
        }
    }
    say(b"  a list of all ", lists(c"many", 0));
    say(b"  with too little room ", lists(c"many", 9));
    fewer(b"  files for them, and one for the folder ");
    made(call(UNLINKAT, [AT_FDCWD, at(c"many"), AT_REMOVEDIR]));
    fewer(b"  the folder has gone ")
}
/// The root can only be read there.
fn other_places() {
    for (words, path) in [
        (&b"/proc/self/stat:"[..], c"/proc/self/stat"),
        (b"/proc:", c"/proc"),
        (b"/dev/null:", c"/dev/null"),
        (b"this program:", c"/file_attributes"),
    ] {
        title(words);
        say(b"  set ", sets(path, NAME, b"1", CREATE));
        say(b"  another space ", sets(path, c"other.name", b"1", 0));
        say(b"  trusted ", sets(path, c"trusted.name", b"1", 0));
        say(b"  get ", gets(path, c"user.nobody_has_it", 32));
        say(b"  a list's length ", lists(path, 0));
        say(b"  remove ", removes(path, c"user.nobody_has_it"));
    }
}

pub fn main(start: Start) {
    let folder = match start.arguments().nth(1) {
        None => c"/a",
        Some(part) if part == c"another-user" => {
            must(call(CHDIR, [at(c"/a")]));
            return who_may();
        }
        Some(part) if part == c"root" => {
            made(call(MKDIRAT, [AT_FDCWD, at(c"/attributes"), 0o755]));
            c"/attributes"
        }
        Some(_) => no_such_part(),
    };
    must(call(CHDIR, [at(folder)]));
    each_kind_and_name();
    flags_and_lengths();
    names_and_orders();
    lists_and_links();
    descriptors();
    times();
    if folder == c"/a" {
        how_they_count();
        other_places()
    }
}
