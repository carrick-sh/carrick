#![no_std]
#![no_main]

//! linkat(2), symlinkat(2), and a symlink's own attributes: sections 3, 4 and 5 of the plan for
//! 6.5 (#5819). Asks in `/a` (a tmpfs with `/a/m` mounted inside it) or with `root` in
//! `/second_names_dir` on the container's own root. `image` asks about files that came with the
//! container's image: these are copied as they get another name, if they lie in a layer below.
//!
//! No signals and no threads. Unprivileged checks run in a forked child with uid/gid 1000.
//! `/proc/sys/fs/protected_hardlinks` is read and never written.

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
const FCHMODAT2: u64 = number(452, 452);
const FCHOWNAT: u64 = number(260, 54);
const UTIMENSAT: u64 = number(280, 88);
const SETUID: u64 = number(105, 146);
const SETGID: u64 = number(106, 144);
const AT_SYMLINK_FOLLOW: u64 = 0x400;
const O_TMPFILE: u64 = 0o20000000 | O_DIRECTORY;
const USER: u64 = 1000;
const GID2: u64 = 2000;

fn at(path: &CStr) -> u64 {
    path.as_ptr() as u64
}
fn link_as(olddir: u64, old: &CStr, newdir: u64, new: &CStr, flags: u64) -> i64 {
    call(LINKAT, [olddir, at(old), newdir, at(new), flags])
}
fn link(old: &CStr, new: &CStr) -> i64 {
    link_as(AT_FDCWD, old, AT_FDCWD, new, 0)
}
fn symlink(target: &CStr, linkpath: &CStr) -> i64 {
    call(SYMLINKAT, [at(target), AT_FDCWD, at(linkpath)])
}
fn mkdir(path: &CStr, mode: u64) {
    must(call(MKDIRAT, [AT_FDCWD, at(path), mode]));
    chmod(path, mode);
}
fn chmod(path: &CStr, mode: u64) {
    must(call(FCHMODAT, [AT_FDCWD, at(path), mode, 0]));
}
fn chown(path: &CStr, uid: u64, gid: u64) {
    must(call(FCHOWNAT, [AT_FDCWD, at(path), uid, gid, 0]));
}
fn file(path: &CStr, uid: u64, mode: u64) {
    let fd = must(call(
        OPENAT,
        [AT_FDCWD, at(path), O_CREAT | O_EXCL | O_RDWR, mode],
    ));
    must(call(CLOSE, [fd]));
    chown(path, uid, uid);
    chmod(path, mode);
}
fn lstat(path: &CStr) -> Stat {
    match Stat::of(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW) {
        Ok(s) => s,
        Err(e) => stop(b"  lstat failed: ", e),
    }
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
fn proc_fd_path(fd: u64, buf: &mut [u8; 32]) -> &CStr {
    let prefix = b"/proc/self/fd/";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut n = fd;
    let mut digits = [0u8; 20];
    let mut len = 0;
    if n == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while n > 0 {
            digits[len] = b'0' + (n % 10) as u8;
            n /= 10;
            len += 1;
        }
    }
    let mut i = prefix.len();
    while len > 0 {
        len -= 1;
        buf[i] = digits[len];
        i += 1;
    }
    buf[i] = 0;
    CStr::from_bytes_until_nul(buf).expect("nul")
}
fn read_protected_hardlinks() -> i64 {
    let fd = open(c"/proc/sys/fs/protected_hardlinks", 0);
    if fd < 0 {
        return fd;
    }
    let mut b = [0u8; 4];
    let n = call(READ, [fd as u64, b.as_mut_ptr() as u64, 4]);
    must(call(CLOSE, [fd as u64]));
    if n <= 0 {
        return n;
    }
    (b[0] - b'0') as i64
}
fn links_section(base: &CStr, other_file: &CStr, other_free: &CStr) {
    title(b"link basics and error order:");
    must(call(CHDIR, [at(base)]));
    mkdir(c"l", 0o777);
    must(call(CHDIR, [at(c"l")]));

    file(c"f", 0, 0o644);
    file(c"taken", 0, 0o644);
    mkdir(c"d", 0o755);
    must(symlink(c"f", c"sym"));

    say(b"  basic link ", link(c"f", c"f2"));
    let sf = lstat(c"f");
    let sf2 = lstat(c"f2");
    say(b"    same inode ", (sf.inode == sf2.inode).into());
    say(b"    links now 2 ", (sf.links == 2).into());

    say(b"  taken name ", link(c"f", c"taken"));
    say(b"  missing source onto taken ", link(c"missing", c"taken"));
    say(b"  dir onto taken ", link(c"d", c"taken"));
    say(b"  cross-mount onto taken ", link(other_file, c"taken"));
    say(b"  dir source ", link(c"d", c"d2"));
    say(b"  cross-mount file ", link(c"f", other_free));
    say(b"  cross-mount dir ", link(c"d", other_free));

    say(b"  link of symlink default ", link(c"sym", c"sym_link"));
    say(
        b"    is symlink ",
        ((lstat(c"sym_link").mode & 0o170000) == 0o120000).into(),
    );
    say(
        b"  link of symlink follow ",
        link_as(AT_FDCWD, c"sym", AT_FDCWD, c"sym_follow", AT_SYMLINK_FOLLOW),
    );
    say(
        b"    is regular ",
        ((lstat(c"sym_follow").mode & 0o170000) == 0o100000).into(),
    );
    say(
        b"  AT_SYMLINK_NOFOLLOW ",
        link_as(AT_FDCWD, c"f", AT_FDCWD, c"bad1", AT_SYMLINK_NOFOLLOW),
    );
    say(
        b"  unknown flag ",
        link_as(AT_FDCWD, c"f", AT_FDCWD, c"bad2", 0x10000),
    );
    say(b"  slash behind target ", link(c"f", c"new/"));
    say(b"  slash behind source ", link(c"f/", c"new"));

    title(b"unlinked and O_TMPFILE:");
    let fd = must(open(c"gone", O_CREAT | O_EXCL | O_RDWR));
    must(call(UNLINKAT, [AT_FDCWD, at(c"gone"), 0]));
    say(
        b"  unlinked AT_EMPTY_PATH ",
        link_as(fd, c"", AT_FDCWD, c"revive1", AT_EMPTY_PATH),
    );
    let mut pbuf = [0u8; 32];
    let pfd = proc_fd_path(fd, &mut pbuf);
    say(
        b"  unlinked /proc/self/fd ",
        link_as(AT_FDCWD, pfd, AT_FDCWD, c"revive2", AT_SYMLINK_FOLLOW),
    );
    must(call(CLOSE, [fd]));

    let tmp = call(OPENAT, [AT_FDCWD, at(c"."), O_TMPFILE | O_RDWR, 0o644]);
    if tmp >= 0 {
        let mut pbuf = [0u8; 32];
        let pfd = proc_fd_path(tmp as u64, &mut pbuf);
        say(
            b"  O_TMPFILE first link ",
            link_as(AT_FDCWD, pfd, AT_FDCWD, c"tmp1", AT_SYMLINK_FOLLOW),
        );
        say(
            b"  O_TMPFILE second link ",
            link_as(AT_FDCWD, pfd, AT_FDCWD, c"tmp2", AT_SYMLINK_FOLLOW),
        );
        must(call(CLOSE, [tmp as u64]));
    } else {
        say(b"  O_TMPFILE open ", tmp);
    }
    let tmp_excl = call(
        OPENAT,
        [AT_FDCWD, at(c"."), O_TMPFILE | O_EXCL | O_RDWR, 0o644],
    );
    if tmp_excl >= 0 {
        let mut pbuf = [0u8; 32];
        let pfd = proc_fd_path(tmp_excl as u64, &mut pbuf);
        say(
            b"  O_TMPFILE|O_EXCL link ",
            link_as(AT_FDCWD, pfd, AT_FDCWD, c"tmp_excl", AT_SYMLINK_FOLLOW),
        );
        must(call(CLOSE, [tmp_excl as u64]));
    } else {
        say(b"  O_TMPFILE|O_EXCL open ", tmp_excl);
    }
    must(call(CHDIR, [at(base)]));
}
fn symlinks_section(base: &CStr) {
    title(b"symlink basics:");
    must(call(CHDIR, [at(base)]));
    mkdir(c"s", 0o777);
    must(call(CHDIR, [at(c"s")]));

    file(c"taken", 0, 0o644);
    say(b"  empty target ", symlink(c"", c"e1"));
    say(b"  empty target onto taken ", symlink(c"", c"taken"));

    let mut long4095 = [b'a'; 4096];
    long4095[4095] = 0;
    let t4095 = CStr::from_bytes_with_nul(&long4095).expect("nul");
    say(b"  len 4095 ", symlink(t4095, c"l4095"));
    let mut rbuf = [0u8; 4096];
    say(
        b"    readlink len ",
        call(
            READLINKAT,
            [AT_FDCWD, at(c"l4095"), rbuf.as_mut_ptr() as u64, 4096],
        ),
    );
    let mut long4096 = [b'a'; 4097];
    long4096[4096] = 0;
    let t4096 = CStr::from_bytes_with_nul(&long4096).expect("nul");
    say(b"  len 4096 ", symlink(t4096, c"l4096"));

    say(b"  taken name ", symlink(c"x", c"taken"));
    must(symlink(c"nowhere", c"dangling"));
    say(b"  onto dangling symlink ", symlink(c"x", c"dangling"));
    say(b"  slash behind new name ", symlink(c"x", c"new/"));

    title(b"symlink own attributes:");
    file(c"target", 0, 0o644);
    must(symlink(c"target", c"attr_sym"));
    let t_before = lstat(c"target");
    say(
        b"  lchown symlink ",
        call(
            FCHOWNAT,
            [AT_FDCWD, at(c"attr_sym"), USER, USER, AT_SYMLINK_NOFOLLOW],
        ),
    );
    let s_after = lstat(c"attr_sym");
    let t_after = lstat(c"target");
    say(
        b"    symlink uid/gid changed ",
        (s_after.user as u64 == USER && s_after.group as u64 == USER).into(),
    );
    say(
        b"    target uid/gid unchanged ",
        (t_after.user == t_before.user && t_after.group == t_before.group).into(),
    );
    let old_ts: [i64; 4] = [1_000_000_000, 0, 1_000_000_000, 0];
    say(
        b"  lutimes symlink ",
        call(
            UTIMENSAT,
            [
                AT_FDCWD,
                at(c"attr_sym"),
                old_ts.as_ptr() as u64,
                AT_SYMLINK_NOFOLLOW,
            ],
        ),
    );
    let s_time = lstat(c"attr_sym");
    let t_time = lstat(c"target");
    say(
        b"    symlink mtime updated ",
        (s_time.written[0] == 1_000_000_000).into(),
    );
    say(
        b"    target mtime unchanged ",
        (t_time.written == t_before.written).into(),
    );
    say(
        b"  fchmodat2 AT_SYMLINK_NOFOLLOW ",
        call(
            FCHMODAT2,
            [AT_FDCWD, at(c"attr_sym"), 0o600, AT_SYMLINK_NOFOLLOW],
        ),
    );
    must(call(CHDIR, [at(base)]));
}
fn as_another_user(base: &CStr) {
    title(b"link in ro dir (as uid 1000):");
    must(call(CHDIR, [at(base)]));
    mkdir(c"lu", 0o777);
    must(call(CHDIR, [at(c"lu")]));
    mkdir(c"ro", 0o755);
    file(c"ro/taken", USER, 0o644);
    chown(c"ro", USER, USER);
    chmod(c"ro", 0o555);
    file(c"ufile", USER, 0o644);
    as_user(|| {
        say(b"  taken in ro dir ", link(c"ufile", c"ro/taken"));
        say(b"  free in ro dir ", link(c"ufile", c"ro/free"));
    });

    title(b"protected_hardlinks (as uid 1000):");
    say(b"  sysctl ", read_protected_hardlinks());
    mkdir(c"ph", 0o777);
    must(call(CHDIR, [at(c"ph")]));
    file(c"own", USER, 0o600);
    file(c"root_600", 0, 0o600);
    file(c"root_644", 0, 0o644);
    file(c"root_666", 0, 0o666);
    file(c"root_suid", 0, 0o4666);
    must(symlink(c"root_666", c"root_sym"));
    as_user(|| {
        say(b"  own 600 ", link(c"own", c"l_own"));
        say(b"  root 600 ", link(c"root_600", c"l_600"));
        say(b"  root 644 ", link(c"root_644", c"l_644"));
        say(b"  root 666 ", link(c"root_666", c"l_666"));
        say(b"  root 4666 setuid ", link(c"root_suid", c"l_suid"));
        say(b"  root symlink ", link(c"root_sym", c"l_sym"));
    });

    title(b"symlink (as uid 1000):");
    must(call(CHDIR, [at(base)]));
    mkdir(c"su", 0o777);
    must(call(CHDIR, [at(c"su")]));
    mkdir(c"ro", 0o755);
    file(c"ro/taken", USER, 0o644);
    chown(c"ro", USER, USER);
    chmod(c"ro", 0o555);
    as_user(|| {
        say(b"  taken in ro dir ", symlink(c"x", c"ro/taken"));
        say(b"  free in ro dir ", symlink(c"x", c"ro/free"));
    });

    mkdir(c"sgid", 0o2777);
    chown(c"sgid", 0, GID2);
    chmod(c"sgid", 0o2777);
    as_user(|| {
        must(symlink(c"hello", c"sgid/sym"));
    });
    let st = lstat(c"sgid/sym");
    say(b"  mode is 0777 ", ((st.mode & 0o7777) == 0o777).into());
    say(b"  size is 5 ", (st.size == 5).into());
    say(
        b"  gid inherited from setgid dir ",
        (st.group as u64 == GID2).into(),
    );
    must(call(CHDIR, [at(base)]));
}

const PWRITE64: u64 = number(18, 68);

fn remove(path: &CStr) -> i64 {
    call(UNLINKAT, [AT_FDCWD, at(path), 0])
}
/// The byte at the beginning, or the error.
fn first(file: u64) -> i64 {
    let mut byte = 0u8;
    match call(PREAD64, [file, &raw mut byte as u64, 1, 0]) {
        1 => byte.into(),
        other => other,
    }
}
fn by_name(path: &CStr) -> i64 {
    let file = must(open(path, 0));
    let byte = first(file);
    must(call(CLOSE, [file]));
    byte
}
fn links_of(file: u64) -> i64 {
    match Stat::opened(file) {
        Ok(stat) => stat.links as i64,
        Err(error) => error,
    }
}
/// The file has these names. Are they one file, and the one that it was? And how many does it say that it has?
fn are_one(before: &Stat, names: &[&CStr]) {
    for name in names {
        let now = lstat(name);
        let same = now.inode == before.inode && now.device == before.device;
        say(b"    the file that it was ", same.into());
        say(b"      so many names ", now.links as i64)
    }
}
fn of_the_image() {
    let (old, second, third) = (c"/etc/passwd", c"/second", c"/third");
    title(b"a file of the image gets two more names, and somebody has it open:");
    let before = lstat(old);
    let reader = must(open(old, 0));
    say(b"  it has so many names ", before.links as i64);
    say(b"  one more ", link(old, second));
    say(b"  and one by that ", link(second, third));
    are_one(&before, &[old, second, third]);
    say(b"  whoever has it open finds so many ", links_of(reader));
    let writer = must(open(third, O_RDWR));
    must(call(PWRITE64, [writer, b"N".as_ptr() as u64, 1, 0]));
    say(b"  written by one name, it begins with ", by_name(old));
    say(b"    and for whoever had it open ", first(reader));
    title(b"its names go, the one from the image first:");
    say(b"  the first ", remove(old));
    are_one(&before, &[second, third]);
    say(b"  nobody finds that one ", opens(open(old, 0)));
    say(b"  it gets it back ", link(second, old));
    are_one(&before, &[old]);
    for name in [second, old] {
        say(b"  one goes ", remove(name));
        say(b"    so many are left ", links_of(writer))
    }
    say(b"  the last ", remove(third));
    say(b"    so many are left ", links_of(writer));
    say(b"    it begins with ", first(writer));
    say(
        b"    it gets no name any more ",
        link_as(writer, c"", AT_FDCWD, c"/late", AT_EMPTY_PATH),
    );
    title(b"only its second name goes:");
    let (old, second) = (c"/bin/true", c"/bin/second");
    let before = lstat(old);
    say(b"  one more ", link(old, second));
    say(b"  it goes ", remove(second));
    are_one(&before, &[old])
}

pub fn main(start: Start) {
    if start.part == b"image" {
        return of_the_image();
    }
    if start.part == b"as-another-user" {
        as_another_user(c"/a");
        return;
    }
    if start.part == b"root-as-another-user" {
        mkdir(c"/second_names_dir", 0o777);
        as_another_user(c"/second_names_dir");
        return;
    }
    let (base, other_file, other_free) = match start.part {
        b"" => {
            file(c"/a/m/other", 0, 0o644);
            (c"/a", c"/a/m/other", c"/a/m/free")
        }
        b"root" => {
            mkdir(c"/second_names_dir", 0o777);
            file(c"/dev/shm/sn_other", 0, 0o644);
            (
                c"/second_names_dir",
                c"/dev/shm/sn_other",
                c"/dev/shm/sn_free",
            )
        }
        _ => no_such_part(),
    };
    links_section(base, other_file, other_free);
    symlinks_section(base);
}
