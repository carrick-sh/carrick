#![no_std]
#![no_main]

//! renameat2(2): every rule of section 2 of the plan for 6.5 (#5819), and the pairs of rows 7 to 14
//! where two reasons to say no meet at once. Asks in `/a` (a tmpfs with `/a/sub/m` mounted inside it)
//! or with `root` in `/renames` on the container's own root.
//!
//! No signals and no threads. Unprivileged checks run in a forked child with uid/gid 1000.

mod shared;
mod shared_files;
use core::ffi::CStr;
use shared::*;
use shared_files::*;

const MKDIRAT: u64 = number(258, 34);
const UNLINKAT: u64 = number(263, 35);
const LINKAT: u64 = number(265, 37);
const SYMLINKAT: u64 = number(266, 36);
const FCHMODAT: u64 = number(268, 53);
const FCHOWNAT: u64 = number(260, 54);
const UTIMENSAT: u64 = number(280, 88);
const RENAMEAT2: u64 = number(316, 276);
const SETUID: u64 = number(105, 146);
const SETGID: u64 = number(106, 144);
const AT_REMOVEDIR: u64 = 0x200;
const NOREPLACE: u64 = 1;
const EXCHANGE: u64 = 2;
const USER: u64 = 1000;
const OK: u64 = 0o755;
const RO: u64 = 0o555;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn rename_as(from: &CStr, to: &CStr, flags: u64) -> i64 {
    call(RENAMEAT2, [AT_FDCWD, at(from), AT_FDCWD, at(to), flags])
}
fn mkdir(path: &CStr, mode: u64) {
    must(call(MKDIRAT, [AT_FDCWD, at(path), mode]));
    chmod(path, mode);
}
fn chmod(path: &CStr, mode: u64) {
    must(call(FCHMODAT, [AT_FDCWD, at(path), mode, 0]));
}
fn chown(path: &CStr, uid: u64) {
    must(call(FCHOWNAT, [AT_FDCWD, at(path), uid, uid, 0]));
}
fn dir(path: &CStr, uid: u64, mode: u64) {
    mkdir(path, mode);
    chown(path, uid);
}
fn file(path: &CStr, uid: u64) {
    let fd = must(call(
        OPENAT,
        [AT_FDCWD, at(path), O_CREAT | O_EXCL | O_RDWR, 0o644],
    ));
    must(call(CLOSE, [fd]));
    chown(path, uid);
}
fn link(from: &CStr, to: &CStr) {
    must(call(LINKAT, [AT_FDCWD, at(from), AT_FDCWD, at(to), 0]));
}
fn symlink(target: &CStr, linkpath: &CStr) {
    must(call(SYMLINKAT, [at(target), AT_FDCWD, at(linkpath)]));
}
fn unlink(path: &CStr) {
    let _ = call(UNLINKAT, [AT_FDCWD, at(path), 0]);
}
fn rmdir(path: &CStr) {
    let _ = call(UNLINKAT, [AT_FDCWD, at(path), AT_REMOVEDIR]);
}
fn exists(path: &CStr) -> i64 {
    Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW).is_ok().into()
}
fn stat_of(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(e) => stop(b"  stat failed: ", e),
    }
}
fn set_old_time(path: &CStr) {
    let ts: [i64; 4] = [1_000_000_000, 0, 1_000_000_000, 0];
    must(call(UTIMENSAT, [AT_FDCWD, at(path), ts.as_ptr() as u64, 0]));
}
fn as_user(f: impl FnOnce()) {
    let child = fork();
    if child == 0 {
        must(call(SETGID, [USER]));
        must(call(SETUID, [USER]));
        f();
        exit(0);
    }
    ended(child, 0);
}
/// Runs a pair in its own clean subdirectory: setup runs as root, rename runs as uid 1000.
fn ask_pair(
    base: &CStr,
    sub: &CStr,
    label: &[u8],
    from: &CStr,
    to: &CStr,
    flags: u64,
    setup: impl FnOnce(),
) {
    must(call(CHDIR, [at(base)]));
    dir(sub, USER, 0o777);
    must(call(CHDIR, [at(sub)]));
    setup();
    as_user(|| {
        say(label, rename_as(from, to, flags));
    });
    must(call(CHDIR, [at(base)]));
}
fn basics(base: &CStr, other_mount: &CStr) {
    title(b"flags and walk basics:");
    must(call(CHDIR, [at(base)]));
    dir(c"b", 0, 0o777);
    must(call(CHDIR, [at(c"b")]));
    file(c"f", 0);
    dir(c"d", 0, OK);
    symlink(c"d", c"sym_to_d");

    say(b"  unknown flag ", rename_as(c"f", c"g", 0x100));
    say(
        b"  noreplace+exchange ",
        rename_as(c"f", c"g", NOREPLACE | EXCHANGE),
    );
    file(c"f2", 0);

    say(b"  missing parent ", rename_as(c"no/a", c"g", 0));
    say(b"  non-dir parent ", rename_as(c"f2/a", c"g", 0));

    say(b"  cross-mount file ", rename_as(c"f2", other_mount, 0));
    say(
        b"  cross-mount missing ",
        rename_as(c"missing", other_mount, 0),
    );
    say(
        b"  cross-mount target dot ",
        rename_as(other_mount, c".", 0),
    );

    say(b"  dot source ", rename_as(c".", c"g", 0));
    say(b"  dot target ", rename_as(c"f2", c".", 0));
    say(b"  dotdot target ", rename_as(c"f2", c"..", 0));
    say(
        b"  dot target noreplace ",
        rename_as(c"f2", c".", NOREPLACE),
    );
    say(
        b"  dotdot target noreplace ",
        rename_as(c"f2", c"..", NOREPLACE),
    );
    say(b"  root source ", rename_as(c"/", c"g", 0));
    say(b"  root target ", rename_as(c"f2", c"/", 0));

    say(b"  missing source ", rename_as(c"missing", c"g", 0));
    say(
        b"  noreplace onto self ",
        rename_as(c"f2", c"f2", NOREPLACE),
    );
    say(
        b"  symlink to dir with slash ",
        rename_as(c"sym_to_d/", c"g", 0),
    );
    say(b"  dir onto non-empty dir ", {
        dir(c"full", 0, OK);
        file(c"full/in", 0);
        rename_as(c"d", c"full", 0)
    });
    must(call(CHDIR, [at(base)]));
}
fn pairs_unprivileged(base: &CStr) {
    title(b"pairs of rows 6 to 14 (as uid 1000):");
    ask_pair(
        base,
        c"p01",
        b"  8+10 dir into self, parent ro ",
        c"p/a",
        c"p/a/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p02",
        b"  8+10 onto parent, parent ro ",
        c"p/a/b",
        c"p/a",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
            dir(c"p/a/b", USER, OK);
            chmod(c"p/a", RO);
        },
    );
    ask_pair(
        base,
        c"p03",
        b"  7+8 into self, slash, missing ",
        c"x",
        c"x/y/",
        0,
        || {},
    );
    ask_pair(
        base,
        c"p04",
        b"  6+8 noreplace onto parent ",
        c"p/a",
        c"p",
        NOREPLACE,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
        },
    );
    ask_pair(
        base,
        c"p05",
        b"  6+7 noreplace, taken, file slash ",
        c"a/",
        c"b",
        NOREPLACE,
        || {
            file(c"a", USER);
            file(c"b", USER);
        },
    );
    ask_pair(
        base,
        c"p06",
        b"  6+10 noreplace, taken, target ro ",
        c"a",
        c"p/b",
        NOREPLACE,
        || {
            file(c"a", USER);
            dir(c"p", USER, OK);
            file(c"p/b", USER);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p07",
        b"  7+10 file slash, parent ro ",
        c"p/a/",
        c"b",
        0,
        || {
            dir(c"p", USER, OK);
            file(c"p/a", USER);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p08",
        b"  7+9 same file, source slash ",
        c"a/",
        c"b",
        0,
        || {
            file(c"a", USER);
            link(c"a", c"b");
        },
    );
    ask_pair(
        base,
        c"p09",
        b"  7+9 same file, target slash ",
        c"a",
        c"b/",
        0,
        || {
            file(c"a", USER);
            link(c"a", c"b");
        },
    );
    ask_pair(
        base,
        c"p10",
        b"  9+10 same file, both ro ",
        c"p/a",
        c"q/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"q", USER, OK);
            file(c"p/a", USER);
            link(c"p/a", c"q/b");
            chmod(c"p", RO);
            chmod(c"q", RO);
        },
    );
    ask_pair(
        base,
        c"p11",
        b"  9+10 same file, sticky, other ",
        c"p/a",
        c"p/b",
        0,
        || {
            dir(c"p", 0, 0o1777);
            file(c"p/a", 0);
            link(c"p/a", c"p/b");
        },
    );
    ask_pair(
        base,
        c"p12",
        b"  10+11 dir onto file, src ro ",
        c"p/a",
        c"b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
            file(c"b", USER);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p13",
        b"  10+11 dir onto file, dst ro ",
        c"a",
        c"p/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"a", USER, OK);
            file(c"p/b", USER);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p14",
        b"  10+11 file onto dir, dst ro ",
        c"a",
        c"p/b",
        0,
        || {
            dir(c"p", USER, OK);
            file(c"a", USER);
            dir(c"p/b", USER, OK);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p15",
        b"  10+11 dir onto sticky file ",
        c"a",
        c"p/b",
        0,
        || {
            dir(c"p", 0, 0o1777);
            dir(c"a", USER, OK);
            file(c"p/b", 0);
        },
    );
    ask_pair(
        base,
        c"p16",
        b"  10+11 file onto sticky dir ",
        c"a",
        c"p/b",
        0,
        || {
            dir(c"p", 0, 0o1777);
            file(c"a", USER);
            dir(c"p/b", 0, OK);
        },
    );
    ask_pair(
        base,
        c"p17",
        b"  10+10 src sticky, dst ro ",
        c"s/a",
        c"p/b",
        0,
        || {
            dir(c"s", 0, 0o1777);
            file(c"s/a", 0);
            dir(c"p", 0, OK);
        },
    );
    ask_pair(
        base,
        c"p18",
        b"  10+10 src ro, dst sticky ",
        c"p/a",
        c"s/b",
        0,
        || {
            dir(c"s", 0, 0o1777);
            file(c"s/b", 0);
            dir(c"p", USER, OK);
            file(c"p/a", USER);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p19",
        b"  11+12 other dir onto file elsewhere ",
        c"p/a",
        c"q/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", 0, OK);
            dir(c"q", USER, OK);
            file(c"q/b", USER);
        },
    );
    ask_pair(
        base,
        c"p20",
        b"  12 other dir 755 elsewhere ",
        c"p/a",
        c"q/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", 0, OK);
            dir(c"q", USER, OK);
        },
    );
    ask_pair(
        base,
        c"p21",
        b"  12+14 other dir onto full elsewhere ",
        c"p/a",
        c"q/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", 0, OK);
            dir(c"q", USER, OK);
            dir(c"q/b", USER, OK);
            file(c"q/b/c", USER);
        },
    );
    ask_pair(
        base,
        c"p22",
        b"  12 other dir 777 elsewhere ",
        c"p/a",
        c"q/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", 0, 0o777);
            dir(c"q", USER, OK);
        },
    );
    ask_pair(
        base,
        c"p23",
        b"  12 own dir 555 elsewhere ",
        c"p/a",
        c"q/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, RO);
            dir(c"q", USER, OK);
        },
    );
    ask_pair(
        base,
        c"p24",
        b"  12 other dir 755 same parent ",
        c"p/a",
        c"p/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", 0, OK);
        },
    );
    ask_pair(
        base,
        c"p25",
        b"  10+14 dir onto full, dst ro ",
        c"a",
        c"p/b",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"a", USER, OK);
            dir(c"p/b", USER, OK);
            file(c"p/b/c", USER);
            chmod(c"p", RO);
        },
    );
    ask_pair(
        base,
        c"p26",
        b"  10+14 dir onto sticky full ",
        c"a",
        c"p/b",
        0,
        || {
            dir(c"p", 0, 0o1777);
            dir(c"a", USER, OK);
            dir(c"p/b", 0, OK);
            file(c"p/b/c", 0);
        },
    );
    ask_pair(
        base,
        c"p27",
        b"  8+11 file onto its own dir ",
        c"p/a",
        c"p",
        0,
        || {
            dir(c"p", USER, OK);
            file(c"p/a", USER);
        },
    );
    ask_pair(
        base,
        c"p28",
        b"  6+8 noreplace into self, taken ",
        c"p",
        c"p/a",
        NOREPLACE,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
        },
    );
    ask_pair(
        base,
        c"p29",
        b"  8 into self, taken by file ",
        c"p",
        c"p/a",
        0,
        || {
            dir(c"p", USER, OK);
            file(c"p/a", USER);
        },
    );
    ask_pair(
        base,
        c"p30",
        b"  8+10 file onto grandparent, ro ",
        c"p/a/b",
        c"p",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
            file(c"p/a/b", USER);
            chmod(c"p/a", RO);
        },
    );
    ask_pair(
        base,
        c"p31",
        b"  8+10 dir onto grandparent, ro ",
        c"p/a/b",
        c"p",
        0,
        || {
            dir(c"p", USER, OK);
            dir(c"p/a", USER, OK);
            dir(c"p/a/b", USER, OK);
            chmod(c"p/a", RO);
        },
    );
    ask_pair(
        base,
        c"p32",
        b"  8+10 file onto parent, ro ",
        c"p/b",
        c"p",
        0,
        || {
            dir(c"p", USER, OK);
            file(c"p/b", USER);
            chmod(c"p", RO);
        },
    );
    must(call(CHDIR, [at(base)]));
    dir(c"p33", USER, 0o777);
    must(call(CHDIR, [at(c"p33")]));
    file(c"a", USER);
    link(c"a", c"b");
    as_user(|| {
        say(b"  9 two names of one file ", rename_as(c"a", c"b", 0));
        say(
            b"    both stay ",
            (exists(c"a") == 1 && exists(c"b") == 1).into(),
        );
        say(
            b"  9+6 two names, noreplace ",
            rename_as(c"a", c"b", NOREPLACE),
        );
    });
    ask_pair(
        base,
        c"p34",
        b"  7 target slash, file, free ",
        c"a",
        c"b/",
        0,
        || {
            file(c"a", USER);
        },
    );
    ask_pair(
        base,
        c"p35",
        b"  7+10 target slash, file, src ro ",
        c"p/a",
        c"b/",
        0,
        || {
            dir(c"p", USER, OK);
            file(c"p/a", USER);
            chmod(c"p", RO);
        },
    );
}
fn mount_pairs() {
    title(b"pairs with a mount point (/a/sub/m, as uid 1000):");
    must(call(CHDIR, [at(c"/a/sub")]));
    chmod(c"/a/sub", 0o777);
    chmod(c"/a/sub/m", 0o777);

    as_user(|| {
        say(
            b"  3+5 two mounts, source missing ",
            rename_as(c"x", c"m/y", 0),
        );
    });
    file(c"a", USER);
    file(c"m/y", USER);
    as_user(|| {
        say(
            b"  3+6 two mounts, taken, noreplace ",
            rename_as(c"a", c"m/y", NOREPLACE),
        );
        say(b"  7+3 slash, two mounts ", rename_as(c"a/", c"m/b", 0));
    });
    unlink(c"a");
    unlink(c"m/y");

    chmod(c"/a/sub", RO);
    as_user(|| {
        say(b"  13+10 mount point, parent ro ", rename_as(c"m", c"z", 0));
    });
    chmod(c"/a/sub", 0o777);

    as_user(|| {
        say(b"  13 mount point ", rename_as(c"m", c"z", 0));
        say(b"  13+8 mount point into self ", rename_as(c"m", c"m/z", 0));
    });

    file(c"a", USER);
    as_user(|| {
        say(b"  13+11 file onto mount point ", rename_as(c"a", c"m", 0));
    });
    unlink(c"a");

    dir(c"p", USER, OK);
    chmod(c"/a/sub/m", OK);
    as_user(|| {
        say(
            b"  13+12 other mount point elsewhere ",
            rename_as(c"m", c"p/z", 0),
        );
    });
    chmod(c"/a/sub/m", 0o777);
    rmdir(c"p");

    dir(c"a", USER, OK);
    chmod(c"/a/sub", 0o1777);
    as_user(|| {
        say(
            b"  13+10 onto mount point, sticky ",
            rename_as(c"a", c"m", 0),
        );
    });
    chmod(c"/a/sub", 0o777);
    as_user(|| {
        say(
            b"  13+6 noreplace onto mount point ",
            rename_as(c"a", c"m", NOREPLACE),
        );
    });
    file(c"m/x", USER);
    as_user(|| {
        say(
            b"  13+14 dir onto full mount point ",
            rename_as(c"a", c"m", 0),
        );
    });
    unlink(c"m/x");
    rmdir(c"a");

    dir(c"m/a", USER, OK);
    as_user(|| {
        say(
            b"  8+13 inside mount onto mount ",
            rename_as(c"m/a", c"m", 0),
        );
    });
    rmdir(c"m/a");

    dir(c"p", USER, OK);
    dir(c"p/a", USER, RO);
    as_user(|| {
        say(
            b"  12+13 own ro dir onto mount ",
            rename_as(c"p/a", c"m", 0),
        );
    });
    rmdir(c"p/a");
    rmdir(c"p");
}
fn unsearchable_parent(base: &CStr) {
    title(b"unsearchable parent (as uid 1000):");
    must(call(CHDIR, [at(base)]));
    dir(c"u", 0, 0o777);
    must(call(CHDIR, [at(c"u")]));
    dir(c"nosearch", 0, 0o600);
    file(c"nosearch/x", 0);
    as_user(|| {
        say(b"  unsearchable parent ", rename_as(c"nosearch/x", c"g", 0));
    });
    must(call(CHDIR, [at(base)]));
}
fn folder_above_mount() {
    title(b"folder above mount:");
    must(call(CHDIR, [at(c"/a")]));
    say(
        b"  folder above mount moves ",
        rename_as(c"sub", c"sub2", 0),
    );
}
fn times_and_links(base: &CStr) {
    title(b"times and link counts:");
    must(call(CHDIR, [at(base)]));
    dir(c"t", 0, 0o777);
    must(call(CHDIR, [at(c"t")]));
    dir(c"p", 0, OK);
    dir(c"q", 0, OK);
    file(c"p/f", 0);
    file(c"q/victim", 0);
    link(c"q/victim", c"q/keep");
    set_old_time(c"p/f");
    set_old_time(c"q/victim");
    set_old_time(c"p");
    set_old_time(c"q");
    let before_f = stat_of(c"p/f");
    let before_p = stat_of(c"p");
    let before_q = stat_of(c"q");

    say(b"  rename onto self ", rename_as(c"p/f", c"p/f", 0));
    let same_f = stat_of(c"p/f");
    say(
        b"    ctime unchanged ",
        (same_f.changed == before_f.changed).into(),
    );
    say(
        b"    mtime unchanged ",
        (same_f.written == before_f.written).into(),
    );

    say(
        b"  rename replacing victim ",
        rename_as(c"p/f", c"q/victim", 0),
    );
    let after_f = stat_of(c"q/victim");
    let after_v = stat_of(c"q/keep");
    let after_p = stat_of(c"p");
    let after_q = stat_of(c"q");
    say(
        b"    file mtime stays ",
        (after_f.written == before_f.written).into(),
    );
    say(b"    victim links now 1 ", (after_v.links == 1).into());
    say(
        b"    old dir mtime newer ",
        (after_p.written > before_p.written).into(),
    );
    say(
        b"    new dir mtime newer ",
        (after_q.written > before_q.written).into(),
    );

    dir(c"p/sub", 0, OK);
    let p_links_before = stat_of(c"p").links;
    let q_links_before = stat_of(c"q").links;
    say(b"  move dir ", rename_as(c"p/sub", c"q/sub", 0));
    let p_links_after = stat_of(c"p").links;
    let q_links_after = stat_of(c"q").links;
    say(
        b"    old parent links -1 ",
        (p_links_after + 1 == p_links_before).into(),
    );
    say(
        b"    new parent links +1 ",
        (q_links_after == q_links_before + 1).into(),
    );
}

pub fn main(start: Start) {
    if start.part == b"as-another-user" {
        unsearchable_parent(c"/a");
        pairs_unprivileged(c"/a");
        mount_pairs();
        return;
    }
    if start.part == b"root-as-another-user" {
        mkdir(c"/renames_dir", 0o777);
        unsearchable_parent(c"/renames_dir");
        pairs_unprivileged(c"/renames_dir");
        return;
    }
    let (base, other_mount, has_submount) = match start.part {
        b"" => (c"/a", c"/a/sub/m/cross", true),
        b"root" => {
            mkdir(c"/renames_dir", 0o777);
            (c"/renames_dir", c"/dev/shm/renames_cross", false)
        }
        _ => no_such_part(),
    };
    basics(base, other_mount);
    if has_submount {
        folder_above_mount();
    }
    times_and_links(base);
}
