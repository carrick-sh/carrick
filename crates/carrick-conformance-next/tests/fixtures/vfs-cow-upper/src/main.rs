//! Clean-room copy-on-write rootfs semantics probe (#3573).
//!
//! Every operation targets an entry that ships in the IMAGE (the lower layer
//! of Docker's overlay2 rootfs, and of Carrick's per-run root), so each row
//! reports what a guest observes when it first mutates image content.
//! Authority: the native ARM64 Docker oracle for `python:3.12-slim`
//! (Debian 13). The probe prints numeric errno values and booleans only:
//! inode numbers, device numbers and timestamps are not portable identities,
//! so stability is reported as equality between two observations.
//! No waits, subprocesses or guest threads are involved.
use std::ffi::CString;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

fn c(path: &str) -> CString {
    CString::new(path).unwrap_or_default()
}

fn rc(value: i64) -> i32 {
    if value < 0 { errno() } else { 0 }
}

fn stat(path: &str) -> Result<libc::stat, i32> {
    let mut out = std::mem::MaybeUninit::<libc::stat>::uninit();
    let r = unsafe { libc::lstat(c(path).as_ptr(), out.as_mut_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(unsafe { out.assume_init() })
    }
}

fn fstat(fd: i32) -> Result<libc::stat, i32> {
    let mut out = std::mem::MaybeUninit::<libc::stat>::uninit();
    let r = unsafe { libc::fstat(fd, out.as_mut_ptr()) };
    if r < 0 {
        Err(errno())
    } else {
        Ok(unsafe { out.assume_init() })
    }
}

fn stat_errno(path: &str) -> i32 {
    stat(path).err().unwrap_or(0)
}

fn open(path: &str, flags: i32, mode: u32) -> i32 {
    unsafe { libc::open(c(path).as_ptr(), flags | libc::O_CLOEXEC, mode) }
}

fn close(fd: i32) {
    if fd >= 0 {
        unsafe { libc::close(fd) };
    }
}

fn read_fd(fd: i32) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    let mut offset = 0i64;
    loop {
        let n = unsafe { libc::pread(fd, buf.as_mut_ptr().cast(), buf.len(), offset) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
        offset += n as i64;
        if out.len() > 4096 {
            break;
        }
    }
    escape(&out)
}

fn read_path(path: &str) -> String {
    let fd = open(path, libc::O_RDONLY, 0);
    if fd < 0 {
        return format!("errno:{}", errno());
    }
    let out = read_fd(fd);
    close(fd);
    out
}

fn escape(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'\n' => out.push_str("\\n"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out
}

fn write_all(fd: i32, bytes: &[u8]) -> i32 {
    let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    if n < 0 {
        errno()
    } else if n as usize != bytes.len() {
        -2
    } else {
        0
    }
}

/// Sorted `name:type` list of a directory. `std::fs::read_dir` takes the type
/// from getdents64 `d_type` on Linux, so no per-entry stat is issued.
fn list(path: &str) -> String {
    let entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => return format!("errno:{}", error.raw_os_error().unwrap_or(-1)),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return format!("readdir_errno:{}", error.raw_os_error().unwrap_or(-1)),
        };
        let kind = match entry.file_type() {
            Ok(t) if t.is_dir() => "dir",
            Ok(t) if t.is_file() => "reg",
            Ok(t) if t.is_symlink() => "lnk",
            Ok(_) => "other",
            Err(_) => "unknown",
        };
        names.push(format!("{}:{kind}", entry.file_name().to_string_lossy()));
    }
    names.sort();
    format!("[{}]", names.join(","))
}

fn same_identity(a: &libc::stat, b: &libc::stat) -> (bool, bool) {
    (a.st_ino == b.st_ino, a.st_dev == b.st_dev)
}

fn row_copyup_write() {
    let path = "/etc/debian_version";
    let before = stat(path);
    let pre_fd = open(path, libc::O_RDONLY, 0);
    let pre_identity = fstat(pre_fd);
    let fd = open(path, libc::O_WRONLY | libc::O_APPEND, 0);
    println!(
        "copyup_write_open_errno={}",
        if fd < 0 { errno() } else { 0 }
    );
    println!("copyup_write_errno={}", write_all(fd, b"cow\n"));
    close(fd);
    println!("copyup_write_content={}", read_path(path));
    if let (Ok(before), Ok(after)) = (&before, &stat(path)) {
        let (ino, dev) = same_identity(before, after);
        println!("copyup_write_ino_stable={ino}");
        println!("copyup_write_dev_stable={dev}");
        println!("copyup_write_nlink={}", after.st_nlink);
    }
    if let (Ok(pre), Ok(post)) = (&pre_identity, &fstat(pre_fd)) {
        let (ino, dev) = same_identity(pre, post);
        println!("copyup_write_prefd_identity_stable={}", ino && dev);
    }
    println!("copyup_write_prefd_content={}", read_fd(pre_fd));
    close(pre_fd);
}

fn row_copyup_metadata() {
    let path = "/etc/issue";
    let before = stat(path);
    let r = unsafe { libc::chmod(c(path).as_ptr(), 0o600) };
    println!("copyup_chmod_errno={}", rc(r as i64));
    let r = unsafe { libc::lchown(c(path).as_ptr(), 1, 2) };
    println!("copyup_chown_errno={}", rc(r as i64));
    if let (Ok(before), Ok(after)) = (&before, &stat(path)) {
        println!("copyup_chmod_mode={:o}", after.st_mode);
        println!("copyup_chown_owner={}:{}", after.st_uid, after.st_gid);
        let (ino, dev) = same_identity(before, after);
        println!("copyup_chmod_ino_stable={ino}");
        println!("copyup_chmod_dev_stable={dev}");
    }
    println!("copyup_chmod_content={}", read_path(path));

    let path = "/etc/issue.net";
    let r = unsafe { libc::truncate(c(path).as_ptr(), 6) };
    println!("copyup_truncate_errno={}", rc(r as i64));
    println!("copyup_truncate_content={}", read_path(path));

    let path = "/etc/host.conf";
    let times = [
        libc::timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 123_456_789,
        },
        libc::timespec {
            tv_sec: 1_200_000_000,
            tv_nsec: 987_654_321,
        },
    ];
    let r = unsafe { libc::utimensat(libc::AT_FDCWD, c(path).as_ptr(), times.as_ptr(), 0) };
    println!("copyup_utimens_errno={}", rc(r as i64));
    if let Ok(after) = stat(path) {
        println!(
            "copyup_utimens_times={}.{},{}.{}",
            after.st_atime, after.st_atime_nsec, after.st_mtime, after.st_mtime_nsec
        );
    }
    let name = c("user.probe");
    let r = unsafe { libc::setxattr(c(path).as_ptr(), name.as_ptr(), b"v1".as_ptr().cast(), 2, 0) };
    println!("copyup_setxattr_errno={}", rc(r as i64));
    let mut value = [0u8; 16];
    let n = unsafe {
        libc::getxattr(
            c(path).as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if n < 0 {
        println!("copyup_getxattr=errno:{}", errno());
    } else {
        println!("copyup_getxattr={}", escape(&value[..n as usize]));
    }
}

fn row_whiteout_and_readdir() {
    let dir = "/usr/share/base-files";
    let dir_before = stat(dir);
    let old = stat("/usr/share/base-files/motd");
    let r = unsafe { libc::unlink(c("/usr/share/base-files/motd").as_ptr()) };
    println!("whiteout_unlink_errno={}", rc(r as i64));
    println!(
        "whiteout_unlink_stat_errno={}",
        stat_errno("/usr/share/base-files/motd")
    );
    let fd = open(
        "/usr/share/base-files/motd",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o644,
    );
    println!(
        "whiteout_recreate_errno={}",
        if fd < 0 { errno() } else { 0 }
    );
    close(fd);
    if let Ok(now) = stat("/usr/share/base-files/motd") {
        println!("whiteout_recreate_size={}", now.st_size);
        if let Ok(old) = &old {
            println!("whiteout_recreate_new_ino={}", old.st_ino != now.st_ino);
        }
    }
    let fd = open(
        "/usr/share/base-files/new.file",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o644,
    );
    println!("readdir_create_errno={}", if fd < 0 { errno() } else { 0 });
    close(fd);
    let r = unsafe { libc::unlink(c("/usr/share/base-files/info.dir").as_ptr()) };
    println!("readdir_unlink_errno={}", rc(r as i64));
    let r = unsafe { libc::mkdir(c("/usr/share/base-files/sub").as_ptr(), 0o755) };
    println!("readdir_mkdir_errno={}", rc(r as i64));
    println!("readdir_merge={}", list(dir));
    if let (Ok(before), Ok(after)) = (&dir_before, &stat(dir)) {
        println!("dir_nlink_before={}", before.st_nlink);
        println!("dir_nlink_after_mkdir={}", after.st_nlink);
        let (ino, dev) = same_identity(before, after);
        println!("dir_ino_stable={ino}");
        println!("dir_dev_stable={dev}");
    }
}

fn row_opaque_dir() {
    for name in [".bash_logout", ".bashrc", ".profile"] {
        let r = unsafe { libc::unlink(c(&format!("/etc/skel/{name}")).as_ptr()) };
        println!(
            "opaque_unlink_{}_errno={}",
            name.trim_start_matches('.'),
            rc(r as i64)
        );
    }
    let r = unsafe { libc::rmdir(c("/etc/skel").as_ptr()) };
    println!("opaque_rmdir_errno={}", rc(r as i64));
    println!("opaque_rmdir_stat_errno={}", stat_errno("/etc/skel"));
    let r = unsafe { libc::mkdir(c("/etc/skel").as_ptr(), 0o700) };
    println!("opaque_mkdir_errno={}", rc(r as i64));
    println!("opaque_list={}", list("/etc/skel"));
    let r = unsafe { libc::rmdir(c("/usr/share/doc/base-files").as_ptr()) };
    println!("rmdir_nonempty_lower_errno={}", rc(r as i64));
}

fn row_rename() {
    let src = "/usr/share/base-files/profile";
    let before = stat(src);
    let r = unsafe {
        libc::rename(
            c(src).as_ptr(),
            c("/usr/share/base-files/profile.moved").as_ptr(),
        )
    };
    println!("rename_lower_file_errno={}", rc(r as i64));
    println!("rename_lower_file_source_errno={}", stat_errno(src));
    if let (Ok(before), Ok(after)) = (&before, &stat("/usr/share/base-files/profile.moved")) {
        let (ino, dev) = same_identity(before, after);
        println!("rename_lower_file_ino_stable={ino}");
        println!("rename_lower_file_dev_stable={dev}");
        println!(
            "rename_lower_file_size_stable={}",
            before.st_size == after.st_size
        );
    }
    let r = unsafe {
        libc::rename(
            c("/usr/share/base-files/profile.md5sums").as_ptr(),
            c("/tmp/profile.md5sums").as_ptr(),
        )
    };
    println!("rename_lower_file_cross_dir_errno={}", rc(r as i64));
    println!(
        "rename_lower_file_cross_dir_source_errno={}",
        stat_errno("/usr/share/base-files/profile.md5sums")
    );
    println!(
        "rename_lower_file_cross_dir_target_bytes={}",
        read_path("/tmp/profile.md5sums").len()
    );
    let r = unsafe {
        libc::rename(
            c("/usr/share/doc/base-files").as_ptr(),
            c("/usr/share/doc/base-files.moved").as_ptr(),
        )
    };
    println!("rename_lower_dir_errno={}", rc(r as i64));
    println!(
        "rename_lower_dir_child_stat_errno={}",
        stat_errno("/usr/share/doc/base-files.moved/copyright")
    );
    // Whatever the rename answered, the directory's children must survive
    // under exactly one of the two names.
    println!(
        "rename_lower_dir_source_child_stat_errno={}",
        stat_errno("/usr/share/doc/base-files/copyright")
    );
    let r = unsafe { libc::mkdir(c("/tmp/upperdir").as_ptr(), 0o755) };
    println!("rename_upper_dir_mkdir_errno={}", rc(r as i64));
    let r = unsafe { libc::rename(c("/tmp/upperdir").as_ptr(), c("/tmp/upperdir2").as_ptr()) };
    println!("rename_upper_dir_errno={}", rc(r as i64));
    // Replace a lower file with an upper one: the target name must show the new file.
    let fd = open("/tmp/replacement", libc::O_WRONLY | libc::O_CREAT, 0o644);
    println!(
        "rename_over_lower_prep_errno={}",
        write_all(fd, b"replacement\n")
    );
    close(fd);
    let r = unsafe {
        libc::rename(
            c("/tmp/replacement").as_ptr(),
            c("/usr/share/base-files/dot.bashrc").as_ptr(),
        )
    };
    println!("rename_over_lower_errno={}", rc(r as i64));
    println!(
        "rename_over_lower_content={}",
        read_path("/usr/share/base-files/dot.bashrc")
    );
}

fn row_hardlink() {
    let src = "/usr/share/base-files/dot.profile";
    let link = "/usr/share/base-files/dot.profile.link";
    let before = stat(src);
    let r = unsafe { libc::link(c(src).as_ptr(), c(link).as_ptr()) };
    println!("hardlink_lower_errno={}", rc(r as i64));
    if let (Ok(before), Ok(a), Ok(b)) = (&before, &stat(src), &stat(link)) {
        println!("hardlink_lower_nlink={},{}", a.st_nlink, b.st_nlink);
        println!("hardlink_lower_same_ino={}", a.st_ino == b.st_ino);
        println!("hardlink_lower_ino_stable={}", before.st_ino == a.st_ino);
    }
    let fd = open(link, libc::O_WRONLY | libc::O_TRUNC, 0);
    println!("hardlink_write_errno={}", write_all(fd, b"via-link\n"));
    close(fd);
    println!("hardlink_source_content={}", read_path(src));
}

fn row_tmpfile_and_mmap() {
    for dir in ["/usr/share/base-files", "/tmp"] {
        let fd = open(dir, libc::O_TMPFILE | libc::O_RDWR, 0o600);
        println!(
            "tmpfile_{}_errno={}",
            dir.replace('/', "_"),
            if fd < 0 { errno() } else { 0 }
        );
        if fd >= 0 {
            println!(
                "tmpfile_{}_write_errno={}",
                dir.replace('/', "_"),
                write_all(fd, b"t")
            );
        }
        close(fd);
    }
    let path = "/usr/share/base-files/staff-group-for-usr-local";
    let fd = open(path, libc::O_RDONLY, 0);
    let shared = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            8,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            0,
        )
    };
    let private = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            8,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            fd,
            0,
        )
    };
    println!(
        "mmap_lower_errno={}",
        if shared == libc::MAP_FAILED || private == libc::MAP_FAILED {
            errno()
        } else {
            0
        }
    );
    let wfd = open(path, libc::O_WRONLY, 0);
    let n = unsafe { libc::pwrite(wfd, b"MMAPCOW!".as_ptr().cast(), 8, 0) };
    println!("mmap_copyup_write_errno={}", rc(n as i64));
    close(wfd);
    if shared != libc::MAP_FAILED && private != libc::MAP_FAILED {
        let s = unsafe { std::slice::from_raw_parts(shared as *const u8, 8) };
        let p = unsafe { std::slice::from_raw_parts(private as *const u8, 8) };
        println!("mmap_shared_after_copyup={}", escape(s));
        println!("mmap_private_after_copyup={}", escape(p));
    }
    let after = read_path(path);
    println!("mmap_path_after_copyup={}", &after[..8.min(after.len())]);
    close(fd);
}

fn row_statfs() {
    let mut root = std::mem::MaybeUninit::<libc::statfs>::uninit();
    let r = unsafe { libc::statfs(c("/").as_ptr(), root.as_mut_ptr()) };
    println!("statfs_root_errno={}", rc(r as i64));
    if r == 0 {
        let root = unsafe { root.assume_init() };
        println!("statfs_root_type={:#x}", root.f_type);
        println!("statfs_root_has_free_blocks={}", root.f_bavail > 0);
        println!("statfs_root_has_free_inodes={}", root.f_ffree > 0);
    }
    if let (Ok(root), Ok(lower), Ok(upper)) =
        (stat("/"), stat("/etc/passwd"), stat("/etc/debian_version"))
    {
        println!("st_dev_root_eq_lower_file={}", root.st_dev == lower.st_dev);
        println!("st_dev_lower_eq_copied_up={}", lower.st_dev == upper.st_dev);
    }
}

fn main() {
    println!(
        "source_sha256={}",
        option_env!("CARRICK_VFS_COW_UPPER_SOURCE_SHA256").unwrap_or("unbound")
    );
    row_copyup_write();
    row_copyup_metadata();
    row_whiteout_and_readdir();
    row_opaque_dir();
    row_rename();
    row_hardlink();
    row_tmpfile_and_mmap();
    row_statfs();
    println!("done=true");
}
