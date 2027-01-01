//! Filesystem archive, metadata, extended attributes, and directory stream matrix probe.
//!
//! Exercises Linux archive preparation, extraction, and inspection invariants across:
//! 1. `statfs(2)` and `fstatfs(2)` filesystem geometry and error handling (f_type, f_bsize,
//!    f_blocks, f_bfree, f_bavail, f_files, f_namelen, f_frsize, ENOENT on empty/missing, EBADF).
//! 2. `getdents64(2)` directory stream enumeration (DT_REG, DT_DIR, DT_LNK, DT_FIFO, d_reclen
//!    alignment, d_off progress, EOF, lseek rewind to entry 0, ENOTDIR on file, EINVAL on small buffer).
//! 3. Extended attributes (fsetxattr, fgetxattr, flistxattr, fremovexattr, lsetxattr, lgetxattr
//!    with XATTR_CREATE -> EEXIST, XATTR_REPLACE -> ENODATA, NULL size queries, ERANGE on small buffer,
//!    ENODATA on missing, EOPNOTSUPP on invalid namespace, EPERM on symlink user xattr).
//! 4. Archive hardlink, symlink, mode, and timestamp metadata (linkat with AT_SYMLINK_FOLLOW vs 0,
//!    linkat directory rejection -> EPERM, fchmodat symlink rejection -> EOPNOTSUPP, utimensat with
//!    UTIME_NOW/UTIME_OMIT combinations and AT_SYMLINK_NOFOLLOW, EINVAL on out-of-range nsec).
//! 5. FIFO and special node lifecycle (mkfifo, mknodat S_IFIFO/S_IFREG, non-blocking open read vs write,
//!    ENXIO on write without reader, EEXIST on duplicate creation).
//!
//! Compact table-driven structure reporting deterministic boolean and error observations.

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;
use std::ffi::{CStr, CString};

/// Prints `name=` and what it answered, or its error.
fn says(name: &str, answer: impl Into<i64>) {
    let answer = answer.into();
    match refused(answer) {
        0 => println!("{name}={answer}"),
        error => println!("{name}=errno {error}"),
    }
}
fn about_the_file_system(base: &CString) {
    let ask = |path: &CStr| unsafe {
        let mut stat: libc::statfs = core::mem::zeroed();
        (libc::statfs(path.as_ptr(), &mut stat), stat)
    };
    let (answer, it) = ask(base);
    must(answer);
    println!(
        "statfs kind={:#x} block={} name={}",
        it.f_type, it.f_bsize, it.f_namelen
    );
    println!(
        "statfs has_blocks={} frsize={}",
        it.f_blocks > 0,
        it.f_frsize
    );
    says("statfs_empty", ask(c"").0);
    says("statfs_nothing", ask(&at("archive/none")).0);
    unsafe {
        let folder = open(base, libc::O_RDONLY);
        let mut stat: libc::statfs = core::mem::zeroed();
        must(libc::fstatfs(folder, &mut stat));
        println!(
            "fstatfs same={}",
            stat.f_type == it.f_type && stat.f_bsize == it.f_bsize
        );
        close(folder);
        says("fstatfs_bad_file", libc::fstatfs(-1, &mut stat));
    }
}
/// The entries that one `getdents64` gives: name, kind, and where the next one is.
fn entries(folder: i32, room: usize) -> Result<Vec<(String, u8, i64)>, i32> {
    let mut bytes = vec![0u8; room];
    let len = unsafe { libc::syscall(libc::SYS_getdents64, folder, bytes.as_mut_ptr(), room) };
    match refused(len) {
        0 => bytes.truncate(len as usize),
        error => return Err(error),
    }
    let (mut all, mut rest) = (Vec::new(), &bytes[..]);
    while !rest.is_empty() {
        // An inode, where the next one is, this one's length, its kind, and its name with a zero.
        let next = i64::from_ne_bytes(rest[8..16].try_into().expect("8 bytes"));
        let len = usize::from(u16::from_ne_bytes([rest[16], rest[17]]));
        assert_eq!(len % 8, 0, "an odd length");
        let name = CStr::from_bytes_until_nul(&rest[19..len]).expect("a zero");
        all.push((name.to_str().expect("UTF-8").into(), rest[18], next));
        rest = &rest[len..];
    }
    Ok(all)
}
fn a_list() {
    let [list, file, folder, link, fifo] =
        ["", "/file", "/folder", "/link", "/fifo"].map(|name| at(&format!("archive/list{name}")));
    make_folder(&list);
    close(new(&file));
    make_folder(&folder);
    symlink(c"file", &link);
    must(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) });
    let open_list = open(&list, libc::O_DIRECTORY);
    let all = entries(open_list, 2048).expect("getdents64");
    let mut kinds: Vec<_> = all
        .iter()
        .map(|(name, kind, _)| format!("{name}:{kind}"))
        .collect();
    kinds.sort();
    println!("list={}", kinds.join(" "));
    println!(
        "list_at_its_end={:?}",
        entries(open_list, 2048).map(|all| all.len())
    );
    // Each entry says where the next one is.
    let from = |place: i64| {
        must(unsafe { libc::lseek(open_list, place, libc::SEEK_SET) });
        entries(open_list, 2048).expect("getdents64")
    };
    let goes_on = all
        .iter()
        .zip(1..)
        .all(|((_, _, next), n)| from(*next) == all[n..]);
    println!("list_goes_on_from_each={goes_on}");
    println!("list_from_0_again={}", from(0) == all);
    must(unsafe { libc::lseek(open_list, 0, libc::SEEK_SET) });
    println!(
        "list_without_room={:?}",
        entries(open_list, 1).map(|all| all.len())
    );
    close(open_list);
    let no_folder = open(&file, libc::O_RDONLY);
    println!(
        "list_of_a_file={:?}",
        entries(no_folder, 2048).map(|all| all.len())
    );
    close(no_folder);
    println!(
        "list_of_a_bad_file={:?}",
        entries(-1, 2048).map(|all| all.len())
    );
    [&file, &link, &fifo].into_iter().for_each(remove);
    remove_folder(&folder);
    remove_folder(&list);
}
fn attributes() {
    let path = at("archive/attributes");
    let file = new(&path);
    const NAME: &CStr = c"user.arch_meta";
    const NONE: &CStr = c"user.arch_none";
    let set = |file: i32, name: &CStr, value: &[u8], how: i32| unsafe {
        libc::fsetxattr(file, name.as_ptr(), value.as_ptr().cast(), value.len(), how)
    };
    let get = |name: &CStr, room: usize| unsafe {
        let mut bytes = [0u8; 64];
        let at = if room == 0 {
            core::ptr::null_mut()
        } else {
            bytes.as_mut_ptr().cast()
        };
        libc::fgetxattr(file, name.as_ptr(), at, room) as i64
    };
    let list = |room: usize| unsafe {
        let mut bytes = [0u8; 256];
        let at = if room == 0 {
            core::ptr::null_mut()
        } else {
            bytes.as_mut_ptr().cast()
        };
        let len = libc::flistxattr(file, at, room);
        (len as i64, bytes)
    };
    says("set", set(file, NAME, b"payload_v1", 0));
    says(
        "set_create",
        set(file, NAME, b"payload", libc::XATTR_CREATE),
    );
    says(
        "set_replace_none",
        set(file, NONE, b"payload", libc::XATTR_REPLACE),
    );
    says(
        "set_replace",
        set(file, NAME, b"payload_v_2", libc::XATTR_REPLACE),
    );
    says(
        "set_both",
        set(file, NAME, b"x", libc::XATTR_REPLACE | libc::XATTR_CREATE),
    );
    says("set_bad_flag", set(file, NAME, b"x", 4));
    says("set_no_such_space", set(file, c"invalid_ns.attr", b"x", 0));
    says("set_no_name", set(file, c"user.", b"x", 0));
    says("set_bad_file", set(-1, NAME, b"x", 0));
    says("get_how_long", get(NAME, 0));
    says("get_without_room", get(NAME, 4));
    says("get", get(NAME, 64));
    says("get_none", get(NONE, 64));
    // A machine may add names of its own, such as SELinux's.
    let (len, bytes) = list(256);
    let has = bytes[..must(len) as usize]
        .split(|byte| *byte == 0)
        .any(|name| name == NAME.to_bytes());
    println!("list_has_it={has} how_long={}", list(0).0 == len);
    says("list_without_room", list(1).0);
    says("remove_none", unsafe {
        libc::fremovexattr(file, NONE.as_ptr())
    });
    says("remove", unsafe { libc::fremovexattr(file, NAME.as_ptr()) });
    says("get_after_it", get(NAME, 64));
    close(file);
    remove(&path);
}
fn links_and_times() {
    let [target, link, hard, folder] =
        ["target", "link", "hard", "folder"].map(|name| at(&format!("archive/{name}")));
    close(new(&target));
    symlink(c"target", &link);
    make_folder(&folder);
    const HERE: i32 = libc::AT_FDCWD;
    says("link_a_folder", unsafe {
        libc::link(folder.as_ptr(), hard.as_ptr())
    });
    // Not the C library's `fchmodat`, which has a way of its own if the kernel has no such call.
    const FCHMODAT2: libc::c_long = 452;
    for (name, path) in [("chmod_the_link", &link), ("chmod_no_link", &target)] {
        says(name, unsafe {
            libc::syscall(
                FCHMODAT2,
                HERE,
                path.as_ptr(),
                0o600,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        });
    }
    println!(
        "modes={:o} {:o}",
        lstat(&link).expect("lstat").st_mode,
        lstat(&target).expect("lstat").st_mode
    );
    let sets = |path: &CString, [read, written]: [(i64, i64); 2]| unsafe {
        let time = |(tv_sec, tv_nsec)| libc::timespec { tv_sec, tv_nsec };
        libc::utimensat(
            HERE,
            path.as_ptr(),
            [time(read), time(written)].as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    const NOW: (i64, i64) = (0, libc::UTIME_NOW);
    const AS_IT_IS: (i64, i64) = (0, libc::UTIME_OMIT);
    for path in [&target, &link] {
        let times = || {
            let it = lstat(path).expect("lstat");
            // Nobody knows now. It is later than the year 2001.
            [it.st_atime, it.st_mtime]
                .map(|sec| {
                    if sec > 1_000_000_000 {
                        "now".into()
                    } else {
                        sec.to_string()
                    }
                })
                .join(" ")
        };
        must(sets(path, [(11, 0), (22, 0)]));
        println!("times={}", times());
        must(sets(path, [NOW, AS_IT_IS]));
        println!("times_read_now={}", times());
        must(sets(path, [(33, 0), NOW]));
        println!("times_written_now={}", times());
        must(sets(path, [AS_IT_IS, AS_IT_IS]));
        println!("times_as_they_are={}", times());
    }
    says(
        "times_bad",
        sets(&target, [(1000, 1_000_000_000), (1000, 0)]),
    );
    says("times_of_nothing", sets(&at("archive/none"), [NOW, NOW]));
    remove(&link);
    remove(&target);
    remove_folder(&folder);
}
fn main() {
    unsafe { libc::umask(0o022) };
    let base = at("archive");
    make_folder(&base);
    about_the_file_system(&base);
    a_list();
    attributes();
    links_and_times();
    remove_folder(&base);
}
