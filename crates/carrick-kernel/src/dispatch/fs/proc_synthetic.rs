//! `/proc` synthetic path resolution, magic symlinks, and fdinfo generation.

use super::*;

/// `/dev/fd` and `/dev/std{in,out,err}` are symlinks into `/proc/self/fd` on
/// Linux — bash process substitution (`cat <(...)`) passes `/dev/fd/N` to the
/// spawned command, which `open()`s it to dup the pipe. Rewrite an ABSOLUTE
/// such path to its `/proc/self/fd` equivalent so the existing magic-fd
/// machinery serves it (open → dup N; lstat/readlink as a per-fd symlink).
/// Returns `None` for anything else. Only EXACT matches map: `/dev/fd0` (a
/// floppy) must not become `/proc/self/fd0`.
pub(crate) fn rewrite_dev_fd_alias(path: &str) -> Option<String> {
    match path {
        "/dev/fd" => Some("/proc/self/fd".to_string()),
        "/dev/stdin" => Some("/proc/self/fd/0".to_string()),
        "/dev/stdout" => Some("/proc/self/fd/1".to_string()),
        "/dev/stderr" => Some("/proc/self/fd/2".to_string()),
        _ => path
            .strip_prefix("/dev/fd/")
            .map(|rest| format!("/proc/self/fd/{rest}")),
    }
}

pub(crate) fn proc_component_is_self(pid: &str, visible_self: Option<u32>) -> bool {
    matches!(pid, "self" | "thread-self" | "curproc" | "this")
        || pid
            .parse::<u32>()
            .ok()
            .zip(visible_self)
            .is_some_and(|(pid, visible_self)| pid == visible_self)
}

pub(crate) fn is_proc_self_fd_dir(path: &str, visible_self: Option<u32>) -> bool {
    let p = path.strip_suffix('/').unwrap_or(path);
    if p == "/dev/fd" {
        return true;
    }
    let Some(rest) = p.strip_prefix("/proc/") else {
        return false;
    };
    let Some((pid, sub)) = rest.split_once('/') else {
        return false;
    };
    sub == "fd" && proc_component_is_self(pid, visible_self)
}

pub(crate) fn is_proc_self_fdinfo_dir(path: &str, visible_self: Option<u32>) -> bool {
    let p = path.strip_suffix('/').unwrap_or(path);
    let Some(rest) = p.strip_prefix("/proc/") else {
        return false;
    };
    let Some((pid, sub)) = rest.split_once('/') else {
        return false;
    };
    sub == "fdinfo" && proc_component_is_self(pid, visible_self)
}

/// If `path` is a `/proc/{self,thread-self,curproc,this}/fd/N` magic symlink,
/// return the descriptor number N. Used to serve `open()` of these (Linux
/// re-opens the file behind fd N); Apple Rosetta opens its main-binary fd this
/// way.
pub(crate) fn proc_self_fd_number(path: &str, visible_self: Option<u32>) -> Option<i32> {
    let rest = path
        .strip_prefix("/proc/self/fd/")
        .or_else(|| path.strip_prefix("/proc/thread-self/fd/"))
        .or_else(|| path.strip_prefix("/proc/curproc/fd/"))
        .or_else(|| path.strip_prefix("/proc/this/fd/"))
        .or_else(|| {
            let after = path.strip_prefix("/proc/")?;
            let (pid, tail) = after.split_once('/')?;
            if proc_component_is_self(pid, visible_self) {
                tail.strip_prefix("fd/")
            } else {
                None
            }
        })?;
    rest.parse::<i32>().ok()
}

/// If `path` is a `/proc/{self,thread-self,curproc,this,<pid>}/{exe,cwd,root}`
/// magic symlink, which one it is. These readlink to live dispatcher state
/// (the executable path, the cwd, the root), so they are resolved here rather
/// than in the pure `ProcVfs`. carrick is one guest process, so any numeric pid
/// component refers to "self".
pub(crate) fn proc_self_magic_link(path: &str, visible_self: Option<u32>) -> Option<&'static str> {
    let rest = path.strip_prefix("/proc/")?;
    let (pid, leaf) = rest.split_once('/')?;
    // ONLY this process resolves exe/cwd/root from the live dispatcher state.
    // A foreign guest pid must NOT masquerade as self (that would readlink
    // /proc/<other>/exe to OUR executable_path); for those, fall through so the
    // path resolves to ENOENT rather than leaking the inspector's identity.
    if !proc_component_is_self(pid, visible_self) {
        return None;
    }
    match leaf {
        "exe" => Some("exe"),
        "cwd" => Some("cwd"),
        "root" => Some("root"),
        _ => None,
    }
}

/// If `path` is a `/proc/{self,thread-self,curproc,this,<pid>}/ns/<type>` magic
/// symlink of a LIVE process, the namespace `<type>` (e.g. `"uts"`). These are
/// `nsfs` magic links: open(2) resolves them to an opaque namespace OBJECT, NOT
/// by following the `<type>:[<inode>]` readlink target as a path. The liveness
/// gate (`proc_live_pid`) makes a dead or foreign pid return `None` → ENOENT,
/// mirroring `proc_self_magic_link`. carrick models exactly one initial ns per
/// type, so every live pid's link names the same object.
pub(crate) fn proc_ns_link(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/proc/")?;
    let (pid, leaf) = rest.split_once('/')?;
    crate::vfs::proc::proc_live_pid(pid)?;
    let ns_type = leaf.strip_prefix("ns/")?;
    crate::vfs::proc::ns_type_inode(ns_type).map(|_| ns_type)
}

/// The `CLONE_NEW*` flag identifying namespace `<type>` — the value `NS_GET_NSTYPE`
/// returns (ioctl_ns(2)). `*_for_children` map to their base type's flag. `None`
/// for an unrecognised type.
pub(crate) fn ns_type_clone_flag(ns_type: &str) -> Option<u64> {
    Some(match ns_type {
        "mnt" => LINUX_CLONE_NEWNS,
        "uts" => LINUX_CLONE_NEWUTS,
        "ipc" => LINUX_CLONE_NEWIPC,
        "net" => LINUX_CLONE_NEWNET,
        "pid" | "pid_for_children" => LINUX_CLONE_NEWPID,
        "user" => LINUX_CLONE_NEWUSER,
        "cgroup" => LINUX_CLONE_NEWCGROUP,
        "time" | "time_for_children" => LINUX_CLONE_NEWTIME,
        _ => return None,
    })
}

/// The fd number `N` of a `/proc/<self>/fdinfo/N` path, if it is one. Self only
/// (the contents are this process's live fd state); a foreign pid falls through.
pub(crate) fn proc_self_fdinfo_number(path: &str, visible_self: Option<u32>) -> Option<i32> {
    let rest = path.strip_prefix("/proc/")?;
    let (pid, tail) = rest.split_once('/')?;
    if !proc_component_is_self(pid, visible_self) {
        return None;
    }
    tail.strip_prefix("fdinfo/")?.parse::<i32>().ok()
}

pub(crate) fn proc_visible_self(context: &crate::kernel::KernelContext) -> Option<u32> {
    u32::try_from(context.task().key().id.raw())
        .ok()
        .and_then(|pid| crate::namespace::pid::try_ns_self_pid_for(context, pid))
}

/// The file STATUS flags reportable via `fcntl(F_GETFL)` and `/proc/<pid>/fdinfo`.
/// Linux consumes creation-only flags at `open()` and clears them from
/// `f_flags`, so they must not be reported back; only the access mode and the
/// file status flags (O_APPEND/O_NONBLOCK/O_DIRECT/O_SYNC/…) remain. (audit M8)
pub(crate) fn reportable_status_flags(raw: u64) -> u64 {
    const CREATION_ONLY: u64 = LINUX_O_CREAT
        | LINUX_O_EXCL
        | LINUX_O_TRUNC
        | LINUX_O_DIRECTORY
        | LINUX_O_CLOEXEC
        | 0o400 // O_NOCTTY
        | 0o100000 // O_NOFOLLOW
        | 0o20000000; // O_TMPFILE
    raw & !CREATION_ONLY
}

struct HeldHostIdentity {
    host: carrick_vfs::InodeIdentity,
    guest_ino: u64,
    is_immutable_lower: bool,
}

impl Copy for HeldHostIdentity {}

impl Clone for HeldHostIdentity {
    fn clone(&self) -> Self {
        *self
    }
}

enum ReopenAction {
    ByPath {
        target_path: String,
        expected_host: Option<HeldHostIdentity>,
    },
    CopyDescription(
        Box<OpenDescription>,
        Arc<crate::kernel::DescriptionCommon>,
        u64,
    ),
    Errno(LinuxErrno),
    Duplicate,
}

fn duplicate_host_fd_for_reopen(
    raw_fd: i32,
    is_writable: bool,
    is_immutable_lower: bool,
) -> Result<std::os::fd::OwnedFd, LinuxErrno> {
    let dup_fd = unsafe { libc::dup(raw_fd) };
    if dup_fd < 0 {
        let errno = std::io::Error::last_os_error()
            .raw_os_error()
            .map(crate::host_to_linux_errno)
            .unwrap_or(linux_errno::EMFILE);
        return Err(errno);
    }
    let final_fd = if is_writable {
        let fl = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
        if fl >= 0 && (fl & libc::O_ACCMODE) == libc::O_RDONLY {
            if is_immutable_lower {
                unsafe { libc::close(dup_fd) };
                return Err(LINUX_EROFS);
            }
            let cpath = match std::ffi::CString::new(format!("/dev/fd/{dup_fd}")) {
                Ok(cp) => cp,
                Err(_) => {
                    unsafe { libc::close(dup_fd) };
                    return Err(LINUX_EINVAL);
                }
            };
            let upgraded = unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
            if upgraded >= 0 {
                unsafe { libc::close(dup_fd) };
                upgraded
            } else {
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .map(crate::host_to_linux_errno)
                    .unwrap_or(LINUX_EACCES);
                unsafe { libc::close(dup_fd) };
                return Err(errno);
            }
        } else {
            dup_fd
        }
    } else {
        dup_fd
    };
    unsafe { libc::fcntl(final_fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    crate::dispatch::net::set_host_nonblocking(final_fd);
    // SAFETY: `final_fd` is freshly duplicated/opened and valid.
    Ok(unsafe {
        use std::os::fd::FromRawFd;
        std::os::fd::OwnedFd::from_raw_fd(final_fd)
    })
}

impl<'a> FsView<'a> {
    fn check_reopen_dac(
        &self,
        file_mode: u32,
        file_uid: carrick_abi::NsUid,
        file_gid: carrick_abi::NsGid,
        is_dir: bool,
        access: u64,
    ) -> Option<LinuxErrno> {
        if self.dac_overrides_permissions() {
            return None;
        }
        let (uid, gid) = self.dac_identity();
        let mut mask = 0u64;
        if access != LINUX_O_WRONLY {
            mask |= carrick_abi::LINUX_R_OK;
        }
        if access == LINUX_O_WRONLY || access == LINUX_O_RDWR {
            mask |= carrick_abi::LINUX_W_OK;
        }
        crate::dispatch::dac_check(uid, gid, file_uid, file_gid, file_mode, is_dir, mask).err()
    }

    fn prepare_reopen_copy(
        &self,
        open: &OpenDescription,
        common: &crate::kernel::DescriptionCommon,
        flags: u64,
        fd_flags: u64,
    ) -> ReopenAction {
        let accmode = flags & LINUX_O_ACCMODE;
        let is_writable = accmode == LINUX_O_WRONLY || accmode == LINUX_O_RDWR;
        let shared_seals = common.shared_seals();
        let is_secretmem = common.secretmem();

        match open {
            OpenDescription::HostFile {
                host_fd,
                metadata,
                base,
                ..
            } => {
                if flags & LINUX_O_DIRECTORY != 0 {
                    return ReopenAction::Errno(LINUX_ENOTDIR);
                }
                let path_str = metadata.path.to_string_lossy();
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(host_fd.raw(), &mut st) } != 0 {
                    let errno = std::io::Error::last_os_error()
                        .raw_os_error()
                        .map(crate::host_to_linux_errno)
                        .unwrap_or(LINUX_EBADF);
                    return ReopenAction::Errno(errno);
                }
                let (file_uid, file_gid, file_mode) = (
                    carrick_abi::NsUid(st.st_uid),
                    carrick_abi::NsGid(st.st_gid),
                    st.st_mode as u32,
                );
                if let Some(errno) =
                    self.check_reopen_dac(file_mode, file_uid, file_gid, false, accmode)
                {
                    return ReopenAction::Errno(errno);
                }
                let is_immutable_lower = host_fd.private_file_source()
                    == carrick_guest_mem::PrivateFileSource::ImmutableLower;
                let owned = match duplicate_host_fd_for_reopen(
                    host_fd.raw(),
                    is_writable,
                    is_immutable_lower,
                ) {
                    Ok(owned) => owned,
                    Err(errno) => return ReopenAction::Errno(errno),
                };
                let mut new_metadata = metadata.clone();
                if flags & LINUX_O_TRUNC != 0 && is_writable {
                    use std::os::fd::{AsFd, AsRawFd};
                    // Through the host size door, on the reopened object:
                    // a file a shared file window maps is not truncated
                    // (#1338 A1).
                    if let Err(errno) = carrick_vfs::host_size::resize(owned.as_fd(), 0) {
                        return ReopenAction::Errno(crate::host_to_linux_errno(errno));
                    }
                    new_metadata.size = 0;
                    self.invalidate_dentry_host_fd(owned.as_raw_fd());
                }
                let mut new_base = OpenDescriptionBase::new(0).with_fs_identity(
                    base.fs_identity()
                        .unwrap_or(carrick_vfs::FsIdentity::Overlay),
                );
                if let Some(inode) = base.inode() {
                    new_base = new_base.with_inode(inode);
                }
                if let Some(guest_ino) = base.guest_ino() {
                    new_base = new_base.with_guest_ino(guest_ino);
                }
                let new_desc = OpenDescription::File {
                    base: new_base,
                    path: path_str.into_owned(),
                    metadata: new_metadata,
                    contents: FileContents::host_backed_with_lower(owned, is_immutable_lower),
                    offset: 0,
                    writable: is_writable,
                };
                let new_common = Arc::new(crate::kernel::DescriptionCommon::new_with_seals(
                    flags & !LINUX_O_CLOEXEC,
                    shared_seals,
                ));
                if is_secretmem {
                    new_common.set_secretmem(true);
                }
                ReopenAction::CopyDescription(Box::new(new_desc), new_common, fd_flags)
            }
            OpenDescription::ProcExecutable {
                executable, base, ..
            } => {
                if flags & LINUX_O_DIRECTORY != 0 {
                    ReopenAction::Errno(LINUX_ENOTDIR)
                } else if is_writable || flags & LINUX_O_TRUNC != 0 {
                    ReopenAction::Errno(LINUX_EACCES)
                } else {
                    let new_desc = OpenDescription::ProcExecutable {
                        base: OpenDescriptionBase::new(0).with_fs_identity(
                            base.fs_identity().unwrap_or(carrick_vfs::FsIdentity::Proc),
                        ),
                        executable: executable.clone(),
                        offset: 0,
                    };
                    let new_common = Arc::new(crate::kernel::DescriptionCommon::new(
                        flags & !LINUX_O_CLOEXEC,
                    ));
                    ReopenAction::CopyDescription(Box::new(new_desc), new_common, fd_flags)
                }
            }
            OpenDescription::File {
                path,
                metadata,
                contents,
                base,
                ..
            } => {
                if flags & LINUX_O_DIRECTORY != 0 {
                    return ReopenAction::Errno(LINUX_ENOTDIR);
                }
                let is_memfd = shared_seals.lock().is_some();
                let dac_err = if !is_memfd {
                    let mut file_uid = carrick_abi::NsUid(0);
                    let mut file_gid = carrick_abi::NsGid(0);
                    let mut file_mode = metadata.mode;
                    if let Some(hfd) = contents.host_backed_fd() {
                        let mut st: libc::stat = unsafe { std::mem::zeroed() };
                        if unsafe { libc::fstat(hfd, &mut st) } == 0 {
                            file_uid = carrick_abi::NsUid(st.st_uid);
                            file_gid = carrick_abi::NsGid(st.st_gid);
                            file_mode = st.st_mode as u32;
                        }
                    }
                    self.check_reopen_dac(file_mode, file_uid, file_gid, false, accmode)
                } else {
                    None
                };
                let mut new_contents = if dac_err.is_none() && !is_memfd && is_writable {
                    if let Some(hfd) = contents.host_backed_fd() {
                        let fl = unsafe { libc::fcntl(hfd, libc::F_GETFL) };
                        if fl >= 0 && (fl & libc::O_ACCMODE) == libc::O_RDONLY {
                            match duplicate_host_fd_for_reopen(
                                hfd,
                                true,
                                contents.is_immutable_lower(),
                            ) {
                                Ok(owned) => FileContents::host_backed(owned),
                                Err(errno) => return ReopenAction::Errno(errno),
                            }
                        } else {
                            contents.clone()
                        }
                    } else {
                        contents.clone()
                    }
                } else {
                    contents.clone()
                };
                let mut new_metadata = metadata.clone();
                let err = if let Some(errno) = dac_err {
                    Some(errno)
                } else if is_writable && flags & LINUX_O_TRUNC != 0 {
                    match new_contents.len() {
                        Err(errno) => Some(errno),
                        Ok(0) => None,
                        Ok(cur_len) => {
                            // `F_SEAL_WRITE` does not refuse the open: Linux
                            // hands back a writable description whose write(2)
                            // and shared writable mmap then fail. Only the
                            // resize seals decide an `O_TRUNC` (LTP
                            // `memfd_create01` `test_seal_write` shrinks a
                            // write-sealed memfd through exactly this open).
                            if let Err(errno) = memfd_seal_resize_check(
                                common.seals(),
                                0,
                                usize::try_from(cur_len).unwrap_or(usize::MAX),
                            ) {
                                Some(errno)
                            } else if let Err(errno) = new_contents.resize(0) {
                                Some(errno)
                            } else {
                                new_metadata.size = 0;
                                None
                            }
                        }
                    }
                } else {
                    None
                };

                if let Some(errno) = err {
                    ReopenAction::Errno(errno)
                } else {
                    let mut new_base = OpenDescriptionBase::new(0).with_fs_identity(
                        base.fs_identity()
                            .unwrap_or(carrick_vfs::FsIdentity::Overlay),
                    );
                    if let Some(inode) = base.inode() {
                        new_base = new_base.with_inode(inode);
                    }
                    if let Some(guest_ino) = base.guest_ino() {
                        new_base = new_base.with_guest_ino(guest_ino);
                    }
                    let new_desc = OpenDescription::File {
                        base: new_base,
                        path: path.clone(),
                        metadata: new_metadata,
                        contents: new_contents,
                        offset: 0,
                        writable: is_writable,
                    };
                    let new_common = Arc::new(crate::kernel::DescriptionCommon::new_with_seals(
                        flags & !LINUX_O_CLOEXEC,
                        shared_seals,
                    ));
                    if is_secretmem {
                        new_common.set_secretmem(true);
                    }
                    ReopenAction::CopyDescription(Box::new(new_desc), new_common, fd_flags)
                }
            }
            OpenDescription::InMemoryFile {
                path,
                contents,
                max_size,
                base,
                ..
            } => {
                if flags & LINUX_O_DIRECTORY != 0 {
                    return ReopenAction::Errno(LINUX_ENOTDIR);
                }
                if let Some(errno) = self.check_reopen_dac(
                    0o666,
                    carrick_abi::NsUid(0),
                    carrick_abi::NsGid(0),
                    false,
                    accmode,
                ) {
                    ReopenAction::Errno(errno)
                } else {
                    if flags & LINUX_O_TRUNC != 0 && is_writable {
                        contents.write().clear();
                    }
                    let mut new_base = OpenDescriptionBase::new(0).with_fs_identity(
                        base.fs_identity()
                            .unwrap_or(carrick_vfs::FsIdentity::Overlay),
                    );
                    if let Some(inode) = base.inode() {
                        new_base = new_base.with_inode(inode);
                    }
                    if let Some(guest_ino) = base.guest_ino() {
                        new_base = new_base.with_guest_ino(guest_ino);
                    }
                    let new_desc = OpenDescription::InMemoryFile {
                        base: new_base,
                        path: path.clone(),
                        contents: Arc::clone(contents),
                        offset: 0,
                        writable: is_writable,
                        max_size: *max_size,
                    };
                    let new_common = Arc::new(crate::kernel::DescriptionCommon::new_with_seals(
                        flags & !LINUX_O_CLOEXEC,
                        shared_seals,
                    ));
                    if is_secretmem {
                        new_common.set_secretmem(true);
                    }
                    ReopenAction::CopyDescription(Box::new(new_desc), new_common, fd_flags)
                }
            }
            _ => ReopenAction::Duplicate,
        }
    }

    /// Return the held host `(dev, ino)` and pinned `guest_ino` when `path` is
    /// a linked guest path whose current VFS target still resolves to the exact
    /// same object as `raw_fd`. When `Some`, reopening `/proc/self/fd/N` by
    /// path may proceed and then verify the actually opened fd against the
    /// returned identity (closing and falling back to `prepare_reopen_copy` on
    /// mismatch). When `None` (unlinked, renamed over, or replaced), callers
    /// use `prepare_reopen_copy` directly so they never open a different file.
    fn held_host_identity_if_path_matches(
        &self,
        path: &str,
        raw_fd: i32,
        base: &OpenDescriptionBase,
        is_immutable_lower: bool,
    ) -> Option<HeldHostIdentity> {
        if fd_table::is_anon_overlay_path(path) {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
            return None;
        }
        let held_host = carrick_vfs::InodeIdentity::new(st.st_dev as u64, st.st_ino as u64);
        let held_guest_ino = base.guest_ino().unwrap_or_else(|| {
            self.fs
                .rootfs_vfs
                .guest_ino_for_host(held_host.dev, held_host.ino)
                .unwrap_or(held_host.ino)
        });
        let expected = HeldHostIdentity {
            host: held_host,
            guest_ino: held_guest_ino,
            is_immutable_lower,
        };
        if !self.path_matches_expected_host(path, expected, false) {
            return None;
        }
        Some(expected)
    }

    fn path_matches_expected_host(
        &self,
        path: &str,
        expected: HeldHostIdentity,
        allow_lower_copy_up: bool,
    ) -> bool {
        let Some(path_host) = self.fs.rootfs_vfs.path_inode_identity(path) else {
            return false;
        };
        let origin_guest_ino = self
            .fs
            .rootfs_vfs
            .guest_ino_for_host(path_host.dev, path_host.ino);
        let path_guest_ino = origin_guest_ino.unwrap_or(path_host.ino);
        if path_host == expected.host {
            return path_guest_ino == expected.guest_ino;
        }
        allow_lower_copy_up
            && expected.is_immutable_lower
            && origin_guest_ino == Some(expected.guest_ino)
    }

    /// Verify that a newly opened by-path descriptor refers to the exact same
    /// object as the held fd `expected`, closing the TOCTOU window between the
    /// pre-open check and `open_at_path_string`.
    fn opened_fd_matches_held_identity(&self, fd: i32, expected: HeldHostIdentity) -> bool {
        let Some(opened_file) = self.open_file(fd) else {
            return false;
        };
        // Host `(dev, ino)`, pinned `guest_ino`, and `PrivateFileSource` are
        // fixed at open: inspect without recalling.
        let Some(Some((opened_host, pinned_guest_ino, opened_is_immutable_lower))) =
            opened_file.description.inspect_kind(|desc| match desc {
                OpenDescription::HostFile { host_fd, base, .. } => Some((
                    base.inode()?,
                    base.guest_ino(),
                    host_fd.private_file_source()
                        == carrick_guest_mem::PrivateFileSource::ImmutableLower,
                )),
                OpenDescription::File { contents, base, .. } => {
                    let _ = contents.host_backed_fd()?;
                    Some((
                        base.inode()?,
                        base.guest_ino(),
                        contents.is_immutable_lower(),
                    ))
                }
                _ => None,
            })
        else {
            return false;
        };
        let origin_guest_ino = self
            .fs
            .rootfs_vfs
            .guest_ino_for_host(opened_host.dev, opened_host.ino);
        let opened_guest_ino = pinned_guest_ino
            .or(origin_guest_ino)
            .unwrap_or(opened_host.ino);
        if opened_host == expected.host {
            return opened_guest_ino == expected.guest_ino;
        }
        // A writable (or concurrent) reopen of a still-linked immutable lower
        // file copies it up into the upper layer, yielding a new mutable upper
        // `(dev, ino)` whose origin-inode mapping points back to this exact
        // lower file's `guest_ino`. Any unrelated replacement file has either
        // no origin mapping or a different lower origin inode.
        expected.is_immutable_lower
            && !opened_is_immutable_lower
            && origin_guest_ino == Some(expected.guest_ino)
            && opened_guest_ino == expected.guest_ino
    }

    /// Apply `O_TRUNC` to a verified by-path reopened fd. Truncation is
    /// withheld from `open_at_path_string` until post-open identity validation
    /// succeeds so a racing replacement at `target_path` can never be truncated.
    fn apply_deferred_reopen_truncate(
        &self,
        context: &crate::kernel::KernelContext,
        fd: i32,
        target_path: &str,
    ) -> Result<(), LinuxErrno> {
        crate::el1_delegation::recall_path(self.fs, target_path);
        let Some(opened_file) = self.open_file(fd) else {
            return Err(LINUX_EBADF);
        };
        match self.truncate_description(Some(context), &opened_file.description, 0) {
            Ok(DispatchOutcome::Returned { .. }) => Ok(()),
            Ok(DispatchOutcome::Errno { errno }) => Err(errno),
            Err(DispatchError::Errno(errno)) => Err(errno),
            Ok(_) | Err(_) => Err(LINUX_EFAULT),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn reopen_proc_self_fd(
        &self,
        context: &crate::kernel::KernelContext,
        registry: Option<&crate::thread::ThreadRegistry>,
        n: i32,
        flags: u64,
        _resolved: &str,
        reporter: &CompatReporter,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> Result<DispatchOutcome, LinuxErrno> {
        let Some(open_file) = self.open_file(n) else {
            *reservation = None;
            return Ok(self.duplicate_fd(
                n,
                0,
                if flags & LINUX_O_CLOEXEC != 0 {
                    LINUX_FD_CLOEXEC
                } else {
                    0
                },
            ));
        };

        let fd_flags = if flags & LINUX_O_CLOEXEC != 0 {
            LINUX_FD_CLOEXEC
        } else {
            0
        };
        let mut force_copy_fallback = false;
        let action = loop {
            let Some(mut open) =
                crate::kernel::FileDescription::write_for_io(&open_file.description)
            else {
                *reservation = None;
                return Ok(self.duplicate_fd(n, 0, fd_flags));
            };
            let _ = &mut *open;
            let open_ref = &*open;
            let action = if force_copy_fallback {
                self.prepare_reopen_copy(open_ref, open_file.description.common(), flags, fd_flags)
            } else {
                match open_ref {
                    OpenDescription::HostFile {
                        host_fd,
                        metadata,
                        base,
                        ..
                    } => {
                        let target_path = metadata.path.to_string_lossy();
                        let is_immutable_lower = host_fd.private_file_source()
                            == carrick_guest_mem::PrivateFileSource::ImmutableLower;
                        if let Some(expected) = self.held_host_identity_if_path_matches(
                            &target_path,
                            host_fd.raw(),
                            base,
                            is_immutable_lower,
                        ) {
                            ReopenAction::ByPath {
                                target_path: target_path.into_owned(),
                                expected_host: Some(expected),
                            }
                        } else {
                            self.prepare_reopen_copy(
                                open_ref,
                                open_file.description.common(),
                                flags,
                                fd_flags,
                            )
                        }
                    }
                    OpenDescription::File {
                        path,
                        contents,
                        base,
                        ..
                    } => {
                        if let Some(raw_fd) = contents.host_backed_fd()
                            && let Some(expected) = self.held_host_identity_if_path_matches(
                                path,
                                raw_fd,
                                base,
                                contents.is_immutable_lower(),
                            )
                        {
                            ReopenAction::ByPath {
                                target_path: path.clone(),
                                expected_host: Some(expected),
                            }
                        } else {
                            self.prepare_reopen_copy(
                                open_ref,
                                open_file.description.common(),
                                flags,
                                fd_flags,
                            )
                        }
                    }
                    OpenDescription::Directory { path, .. } => ReopenAction::ByPath {
                        target_path: path.clone(),
                        expected_host: None,
                    },
                    OpenDescription::SyntheticFile { path, .. } => ReopenAction::ByPath {
                        target_path: path.clone(),
                        expected_host: None,
                    },
                    _ => self.prepare_reopen_copy(
                        open_ref,
                        open_file.description.common(),
                        flags,
                        fd_flags,
                    ),
                }
            };
            drop(open);

            match action {
                ReopenAction::ByPath {
                    target_path,
                    expected_host,
                } => {
                    *reservation = None;
                    #[cfg(test)]
                    run_reopen_before_open_hook(self, &target_path);
                    let accmode = flags & LINUX_O_ACCMODE;
                    let is_writable = accmode == LINUX_O_WRONLY || accmode == LINUX_O_RDWR;
                    let want_trunc = flags & LINUX_O_TRUNC != 0;
                    // Withhold creation and truncation flags from by-path reopen
                    // until the opened fd's identity is validated against the held
                    // descriptor, so a racing unlink/rename can neither recreate a
                    // deleted path nor truncate a replacement file.
                    let open_flags = if expected_host.is_some() {
                        flags & !(LINUX_O_CREAT | LINUX_O_EXCL | LINUX_O_TRUNC)
                    } else {
                        flags
                    };
                    let outcome = self.open_at_path_string(
                        context,
                        registry,
                        OpenAtArgs {
                            dirfd: LINUX_AT_FDCWD,
                            path: &target_path,
                            flags: open_flags,
                            mode: 0,
                        },
                        reporter,
                    );
                    let Some(expected) = expected_host else {
                        return outcome.map_err(|e| match e {
                            DispatchError::Errno(errno) => errno,
                            _ => LINUX_EFAULT,
                        });
                    };
                    match outcome {
                        Ok(DispatchOutcome::Returned { value }) => {
                            let new_fd = value as i32;
                            if self.opened_fd_matches_held_identity(new_fd, expected) {
                                if want_trunc
                                    && is_writable
                                    && let Err(errno) = self.apply_deferred_reopen_truncate(
                                        context,
                                        new_fd,
                                        &target_path,
                                    )
                                {
                                    self.close_fd_for_internal_rollback(new_fd);
                                    return Ok(DispatchOutcome::errno(errno));
                                }
                                return Ok(DispatchOutcome::returned_i32(new_fd));
                            }
                            self.close_fd_for_internal_rollback(new_fd);
                            force_copy_fallback = true;
                            continue;
                        }
                        Ok(DispatchOutcome::Errno { errno }) => {
                            if errno != linux_errno::EMFILE
                                && errno != linux_errno::ENFILE
                                && (errno == LINUX_ENOENT
                                    || !self.path_matches_expected_host(
                                        &target_path,
                                        expected,
                                        true,
                                    ))
                            {
                                force_copy_fallback = true;
                                continue;
                            }
                            return Ok(DispatchOutcome::errno(errno));
                        }
                        Err(DispatchError::Errno(errno)) => {
                            if errno != linux_errno::EMFILE
                                && errno != linux_errno::ENFILE
                                && (errno == LINUX_ENOENT
                                    || !self.path_matches_expected_host(
                                        &target_path,
                                        expected,
                                        true,
                                    ))
                            {
                                force_copy_fallback = true;
                                continue;
                            }
                            return Err(errno);
                        }
                        Ok(other) => return Ok(other),
                        Err(_) => return Err(LINUX_EFAULT),
                    }
                }
                other => break other,
            }
        };

        match action {
            ReopenAction::ByPath { .. } => Ok(DispatchOutcome::errno(LINUX_ENOENT)),
            ReopenAction::CopyDescription(new_desc, new_common, fd_flags) => {
                if reservation.is_some() {
                    let open_file =
                        crate::dispatch::fd_table::OpenFile::from_open_description_with_common(
                            Arc::new(RwLock::new(*new_desc)),
                            new_common,
                            fd_flags,
                        );
                    match self.install_admitted_open_file(reservation, open_file) {
                        Ok(fd) => Ok(DispatchOutcome::returned_i32(fd)),
                        Err(e) => Ok(DispatchOutcome::errno(e)),
                    }
                } else {
                    Ok(self.install_fd_with_common(*new_desc, new_common, fd_flags))
                }
            }
            ReopenAction::Errno(errno) => Ok(DispatchOutcome::errno(errno)),
            ReopenAction::Duplicate => {
                *reservation = None;
                Ok(self.duplicate_fd(n, 0, fd_flags))
            }
        }
    }

    pub(super) fn proc_self_fd_entries(&self, path: &str, is_fdinfo: bool) -> Vec<RootFsDirEntry> {
        let fds = self.open_fd_numbers();
        let dir_path = std::path::Path::new(path);
        let (kind, mode) = if is_fdinfo {
            (RootFsEntryKind::File, 0o400)
        } else {
            (RootFsEntryKind::Symlink, 0o777)
        };
        fds.into_iter()
            .map(|fd| {
                let name = fd.to_string();
                RootFsDirEntry {
                    metadata: RootFsMetadata {
                        path: dir_path.join(&name),
                        kind,
                        mode,
                        size: 0,
                    },
                    name,
                    ino: 0,
                }
            })
            .collect()
    }

    /// Render `/proc/self/fdinfo/N` (proc_pid_fdinfo(5)): pos, the open flags
    /// (octal), a synthetic mnt_id, and the fd's inode. Pulls the live position
    /// (the in-memory cursor, or a host `lseek` for an overlay-backed file) and
    /// the status flags from the live fd table. `None` if fd N is not open.
    pub(super) fn fdinfo_bytes(&self, n: i32) -> Option<Vec<u8>> {
        let of = self.open_file(n)?;
        let desc = crate::kernel::FileDescription::read_for_io(&of.description);
        let cloexec = of.fd_flags & LINUX_FD_CLOEXEC != 0;
        let flags = reportable_status_flags(of.description.common().status_flags())
            | if cloexec { LINUX_O_CLOEXEC } else { 0 };
        let pos = match desc.as_deref() {
            Some(
                OpenDescription::File { offset, .. }
                | OpenDescription::SyntheticFile { offset, .. }
                | OpenDescription::Directory { offset, .. }
                | OpenDescription::ProcExecutable { offset, .. },
            ) => *offset as u64,
            Some(OpenDescription::HostFile { host_fd, .. }) => {
                host_fd_offset(host_fd.view()).unwrap_or(0)
            }
            _ => 0,
        };
        drop(desc);
        let ino = self.fd_stat_record(n).map(|r| r.ino).unwrap_or(0);
        let mut out = format!("pos:\t{pos}\nflags:\t0{flags:o}\nmnt_id:\t24\nino:\t{ino}\n");
        // An inotify fd's fdinfo also carries one `inotify wd:...mask:...` line
        // per live watch (proc_pid_fdinfo(5)); inotify12 parses the mask from it.
        if let Some(state) = self.inotify_state(n) {
            out.push_str(&state.fdinfo_lines());
        }
        Some(out.into_bytes())
    }

    /// Install a read-only synthetic-bytes fd (e.g. a rendered fdinfo file).
    /// The namespace type (`"uts"`, `"user"`, …) for an fd opened on a
    /// `/proc/<pid>/ns/<type>` nsfs magic link, or `None` if the fd is not such
    /// a link. The fd is a 0-byte `SyntheticFile` whose recorded `path` is the
    /// magic-link path; `proc_ns_link` recognises it. Keys the `NS_GET_*` ioctls.
    pub(super) fn fd_ns_link_type(&self, fd: i32) -> Option<String> {
        let files = self.captured_file_table();
        let table = files.read_open_files();
        let open_file = table.get(&fd)?;
        // The recorded path is fixed at open: inspect without recalling.
        open_file
            .description
            .inspect_kind(|description| {
                proc_ns_link(description.open_path()?).map(|t| t.to_owned())
            })
            .flatten()
    }

    pub(super) fn install_proc_synthetic_bytes(
        &self,
        path: &str,
        contents: Vec<u8>,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> DispatchOutcome {
        let status = flags & !LINUX_O_CLOEXEC;
        let open_file =
            crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::SyntheticFile {
                    path: path.to_string(),
                    contents,
                    offset: 0,
                    origin: carrick_vfs::SyntheticOrigin::Blob,
                    base: OpenDescriptionBase::new(status),
                })),
                status,
                linux_fd_flags_from_open_flags(flags),
            );
        match self.install_admitted_open_file(reservation, open_file) {
            Ok(fd) => DispatchOutcome::returned_i32(fd),
            Err(e) => DispatchOutcome::errno(e),
        }
    }

    pub(in crate::dispatch) fn install_proc_executable_source(
        &self,
        _path: &str,
        executable: crate::dispatch::executable_authority::CurrentExecutable,
        flags: u64,
        reservation: &mut Option<crate::kernel::objects::FileSlotReservation>,
    ) -> DispatchOutcome {
        let status = flags & !LINUX_O_CLOEXEC;
        let open_file =
            crate::dispatch::fd_table::OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::ProcExecutable {
                    offset: 0,
                    base: OpenDescriptionBase::new(status),
                    executable,
                })),
                status,
                linux_fd_flags_from_open_flags(flags),
            );
        match self.install_admitted_open_file(reservation, open_file) {
            Ok(fd) => DispatchOutcome::returned_i32(fd),
            Err(e) => DispatchOutcome::errno(e),
        }
    }

    /// If `path` is `/proc/self/fd/{0,1,2}` (or `/proc/<pid>/fd/...`) and the
    /// guest's stdio is the `carrick run -t` controlling pty, return its
    /// `/dev/pts/N` path. This is the symlink glibc `ttyname(3)` reads to name
    /// the terminal. Only the three stdio fds are mapped (they're the pty
    /// slave under `-t`).
    pub(super) fn proc_self_fd_tty_link(&self, path: &str) -> Option<String> {
        let fd_part = path
            .strip_prefix("/proc/self/fd/")
            .or_else(|| path.strip_prefix("/proc/thread-self/fd/"))?;
        if !matches!(fd_part, "0" | "1" | "2") {
            return None;
        }
        let n = self.pty_table().lock().controlling()?;
        Some(format!("/dev/pts/{n}"))
    }
}

#[cfg(test)]
type ReopenBeforeOpenHook = Box<dyn FnOnce(&FsView<'_>, &str)>;

#[cfg(test)]
thread_local! {
    static REOPEN_BEFORE_OPEN_HOOK: std::cell::RefCell<Option<ReopenBeforeOpenHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
struct ReopenBeforeOpenHookGuard;

#[cfg(test)]
impl ReopenBeforeOpenHookGuard {
    fn install(hook: impl FnOnce(&FsView<'_>, &str) + 'static) -> Self {
        REOPEN_BEFORE_OPEN_HOOK.with(|slot| {
            let prev = slot.borrow_mut().replace(Box::new(hook));
            assert!(prev.is_none(), "nested reopen-before-open hook installed");
        });
        Self
    }
}

#[cfg(test)]
impl Drop for ReopenBeforeOpenHookGuard {
    fn drop(&mut self) {
        REOPEN_BEFORE_OPEN_HOOK.with(|slot| {
            let _ = slot.borrow_mut().take();
        });
    }
}

#[cfg(test)]
fn run_reopen_before_open_hook(fs: &FsView<'_>, target_path: &str) {
    let hook = REOPEN_BEFORE_OPEN_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(hook) = hook {
        hook(fs, target_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn proc_self_fd_reopen_detects_toctou_replacement_and_unlink_before_open() {
        use carrick_abi::{LINUX_O_CREAT, LINUX_O_RDONLY, LINUX_O_RDWR, LINUX_O_TRUNC};
        use carrick_vfs::rootfs::RootFs;
        const RENAMEAT: u64 = 38;
        const OPENAT: u64 = 56;
        const CLOSE: u64 = 57;
        const LSEEK: u64 = 62;
        const READ: u64 = 63;
        const WRITE: u64 = 64;
        const NEWFSTATAT: u64 = 79;
        const FSTAT: u64 = 80;
        const SEEK_SET: u64 = 0;
        let fdcwd = LINUX_AT_FDCWD;

        let lower = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lower.path().join("etc")).unwrap();
        std::fs::create_dir_all(lower.path().join("tmp")).unwrap();
        std::fs::write(
            lower.path().join("etc/race_upper_src"),
            b"orig-upper-body\n",
        )
        .unwrap();
        std::fs::write(
            lower.path().join("etc/race_lower_rw"),
            b"orig-lower-rw-body\n",
        )
        .unwrap();
        std::fs::write(
            lower.path().join("etc/race_lower_ro"),
            b"orig-lower-ro-body\n",
        )
        .unwrap();
        std::fs::write(
            lower.path().join("etc/race_unlink_src"),
            b"orig-unlink-body\n",
        )
        .unwrap();
        std::fs::write(
            lower.path().join("etc/still_linked_trunc"),
            b"00-lower-trunc-body",
        )
        .unwrap();

        let upper = tempfile::tempdir().unwrap();
        let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
        dispatcher.set_fs_backend(Box::new(
            carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap(),
        ));

        let mut memory = LinearMemory::new(0x4000, vec![0; 0x3000]);
        let strings: [(u64, &[u8]); 14] = [
            (0x4000, b"/etc/race_upper_src\0"),
            (0x4040, b"/etc/race_upper\0"),
            (0x4080, b"/tmp/repl_upper\0"),
            (0x40c0, b"/etc/race_lower_rw\0"),
            (0x4100, b"/tmp/repl_lower_rw\0"),
            (0x4140, b"/etc/race_lower_ro\0"),
            (0x4180, b"/tmp/repl_lower_ro\0"),
            (0x41c0, b"/etc/race_unlink_src\0"),
            (0x4200, b"/etc/race_unlink\0"),
            (0x4240, b"/etc/still_linked_trunc\0"),
            (0x4280, b"REPLACEMENT-MUST-SURVIVE"),
            (0x42c0, b"LOWER-REPL-INTACT"),
            (0x4300, b"RO-REPL-BODY"),
            (0x4340, b"ZZ"),
        ];
        for (addr, bytes) in strings {
            memory.write_bytes(addr, bytes).unwrap();
        }
        let proc_path_buf = 0x4400u64;
        let stat_buf = 0x5000u64;
        let read_buf = 0x5200u64;
        let reporter = CompatReporter::default();

        let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| match d
            .dispatch(
                &d.capture_one_task_context().unwrap(),
                SyscallRequest::new(nr, SyscallArgs::from(args)),
                m,
                &reporter,
            )
            .unwrap()
        {
            DispatchOutcome::Returned { value } => value as i64,
            DispatchOutcome::Errno { errno } => errno.guest_retval(),
            other => panic!("unexpected outcome {other:?}"),
        };
        let path_ino = |d: &mut SyscallDispatcher, m: &mut LinearMemory, path: u64| -> u64 {
            assert_eq!(run(d, m, NEWFSTATAT, [fdcwd, path, stat_buf, 0, 0, 0]), 0);
            let bytes = m
                .read_bytes(stat_buf, core::mem::size_of::<carrick_abi::LinuxStat>())
                .unwrap();
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let fd_fstat_ino = |d: &mut SyscallDispatcher, m: &mut LinearMemory, fd: i64| -> u64 {
            assert_eq!(run(d, m, FSTAT, [fd as u64, stat_buf, 0, 0, 0, 0]), 0);
            let bytes = m
                .read_bytes(stat_buf, core::mem::size_of::<carrick_abi::LinuxStat>())
                .unwrap();
            <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
                .unwrap()
                .st_ino
        };
        let create_file = |d: &mut SyscallDispatcher,
                           m: &mut LinearMemory,
                           path: u64,
                           body_addr: u64,
                           body_len: usize|
         -> u64 {
            let fd = run(
                d,
                m,
                OPENAT,
                [
                    fdcwd,
                    path,
                    LINUX_O_CREAT | LINUX_O_RDWR | LINUX_O_TRUNC,
                    0o644,
                    0,
                    0,
                ],
            );
            assert!(fd >= 0, "create_file open failed: {fd}");
            assert_eq!(
                run(
                    d,
                    m,
                    WRITE,
                    [fd as u64, body_addr, body_len as u64, 0, 0, 0]
                ),
                body_len as i64
            );
            let ino = fd_fstat_ino(d, m, fd);
            assert_eq!(run(d, m, CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
            ino
        };
        let read_fd = |d: &mut SyscallDispatcher, m: &mut LinearMemory, fd: i64| -> Vec<u8> {
            let n = run(d, m, READ, [fd as u64, read_buf, 128, 0, 0, 0]);
            assert!(n >= 0, "read({fd}) failed: {n}");
            m.read_bytes(read_buf, n as usize).unwrap()
        };
        let reopen_proc_fd =
            |d: &mut SyscallDispatcher, m: &mut LinearMemory, fd: i64, flags: u64| -> i64 {
                let p = format!("/proc/self/fd/{fd}\0");
                m.write_bytes(proc_path_buf, p.as_bytes()).unwrap();
                run(d, m, OPENAT, [fdcwd, proc_path_buf, flags, 0, 0, 0])
            };

        // --- Case 1: Copied-up upper file, O_RDWR | O_TRUNC reopen, renamed over in TOCTOU window ---
        let lower_ino_1 = path_ino(&mut dispatcher, &mut memory, 0x4000);
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                RENAMEAT,
                [fdcwd, 0x4000, fdcwd, 0x4040, 0, 0]
            ),
            0
        );
        let fd1 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x4040, LINUX_O_RDWR, 0, 0, 0],
        );
        assert!(fd1 >= 0);
        assert_eq!(fd_fstat_ino(&mut dispatcher, &mut memory, fd1), lower_ino_1);
        let repl_ino_1 = create_file(&mut dispatcher, &mut memory, 0x4080, 0x4280, 24);
        assert_ne!(repl_ino_1, lower_ino_1);

        let fired1 = Arc::new(AtomicBool::new(false));
        let fired1_hook = Arc::clone(&fired1);
        let reopened1 = {
            let _guard = ReopenBeforeOpenHookGuard::install(move |fs, target_path| {
                assert_eq!(target_path, "/etc/race_upper");
                fired1_hook.store(true, Ordering::SeqCst);
                fs.fs
                    .rootfs_vfs
                    .rename_with_flags("/tmp/repl_upper", "/etc/race_upper", false)
                    .expect("racing rename over /etc/race_upper must succeed");
            });
            reopen_proc_fd(
                &mut dispatcher,
                &mut memory,
                fd1,
                LINUX_O_RDWR | LINUX_O_TRUNC,
            )
        };
        assert!(fired1.load(Ordering::SeqCst), "TOCTOU seam 1 did not fire");
        assert!(
            reopened1 >= 0,
            "TOCTOU fallback reopen 1 failed: {reopened1}"
        );
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, reopened1),
            lower_ino_1,
            "TOCTOU reopen must return original object, not replacement"
        );
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                WRITE,
                [reopened1 as u64, 0x4340, 2, 0, 0, 0]
            ),
            2
        );
        // Original held fd must reflect truncation + "ZZ" write.
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                LSEEK,
                [fd1 as u64, 0, SEEK_SET, 0, 0, 0]
            ),
            0
        );
        assert_eq!(read_fd(&mut dispatcher, &mut memory, fd1), b"ZZ");
        // Replacement at /etc/race_upper must be completely untouched (neither truncated nor overwritten).
        let repl_check_1 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x4040, LINUX_O_RDONLY, 0, 0, 0],
        );
        assert!(repl_check_1 >= 0);
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, repl_check_1),
            repl_ino_1
        );
        assert_eq!(
            read_fd(&mut dispatcher, &mut memory, repl_check_1),
            b"REPLACEMENT-MUST-SURVIVE",
            "replacement file must not be truncated or overwritten across TOCTOU window"
        );
        for fd in [repl_check_1, reopened1, fd1] {
            assert_eq!(
                run(
                    &mut dispatcher,
                    &mut memory,
                    CLOSE,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }

        // --- Case 2: Immutable lower RO file, O_RDWR | O_TRUNC reopen, renamed over in TOCTOU window ---
        let lower_ino_2 = path_ino(&mut dispatcher, &mut memory, 0x40c0);
        let fd2 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x40c0, LINUX_O_RDONLY, 0, 0, 0],
        );
        assert!(fd2 >= 0);
        assert_eq!(fd_fstat_ino(&mut dispatcher, &mut memory, fd2), lower_ino_2);
        let repl_ino_2 = create_file(&mut dispatcher, &mut memory, 0x4100, 0x42c0, 17);
        assert_ne!(repl_ino_2, lower_ino_2);

        let fired2 = Arc::new(AtomicBool::new(false));
        let fired2_hook = Arc::clone(&fired2);
        let reopened2 = {
            let _guard = ReopenBeforeOpenHookGuard::install(move |fs, target_path| {
                assert_eq!(target_path, "/etc/race_lower_rw");
                fired2_hook.store(true, Ordering::SeqCst);
                fs.fs
                    .rootfs_vfs
                    .rename_with_flags("/tmp/repl_lower_rw", "/etc/race_lower_rw", false)
                    .expect("racing rename over /etc/race_lower_rw must succeed");
            });
            reopen_proc_fd(
                &mut dispatcher,
                &mut memory,
                fd2,
                LINUX_O_RDWR | LINUX_O_TRUNC,
            )
        };
        assert!(fired2.load(Ordering::SeqCst), "TOCTOU seam 2 did not fire");
        assert_eq!(
            reopened2,
            LINUX_EROFS.guest_retval(),
            "writable reopen of replaced immutable lower fd must fall back to EROFS"
        );
        let repl_check_2 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x40c0, LINUX_O_RDONLY, 0, 0, 0],
        );
        assert!(repl_check_2 >= 0);
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, repl_check_2),
            repl_ino_2
        );
        assert_eq!(
            read_fd(&mut dispatcher, &mut memory, repl_check_2),
            b"LOWER-REPL-INTACT",
            "replacement over lower path must not be truncated across TOCTOU window"
        );
        assert_eq!(
            std::fs::read(lower.path().join("etc/race_lower_rw")).unwrap(),
            b"orig-lower-rw-body\n"
        );
        for fd in [repl_check_2, fd2] {
            assert_eq!(
                run(
                    &mut dispatcher,
                    &mut memory,
                    CLOSE,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }

        // --- Case 3: Immutable lower RO file, O_RDONLY reopen, renamed over in TOCTOU window ---
        let lower_ino_3 = path_ino(&mut dispatcher, &mut memory, 0x4140);
        let fd3 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x4140, LINUX_O_RDONLY, 0, 0, 0],
        );
        assert!(fd3 >= 0);
        let repl_ino_3 = create_file(&mut dispatcher, &mut memory, 0x4180, 0x4300, 12);
        assert_ne!(repl_ino_3, lower_ino_3);

        let fired3 = Arc::new(AtomicBool::new(false));
        let fired3_hook = Arc::clone(&fired3);
        let reopened3 = {
            let _guard = ReopenBeforeOpenHookGuard::install(move |fs, target_path| {
                assert_eq!(target_path, "/etc/race_lower_ro");
                fired3_hook.store(true, Ordering::SeqCst);
                fs.fs
                    .rootfs_vfs
                    .rename_with_flags("/tmp/repl_lower_ro", "/etc/race_lower_ro", false)
                    .expect("racing rename over /etc/race_lower_ro must succeed");
            });
            reopen_proc_fd(&mut dispatcher, &mut memory, fd3, LINUX_O_RDONLY)
        };
        assert!(fired3.load(Ordering::SeqCst), "TOCTOU seam 3 did not fire");
        assert!(
            reopened3 >= 0,
            "RO TOCTOU fallback reopen failed: {reopened3}"
        );
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, reopened3),
            lower_ino_3
        );
        assert_eq!(
            read_fd(&mut dispatcher, &mut memory, reopened3),
            b"orig-lower-ro-body\n"
        );
        for fd in [reopened3, fd3] {
            assert_eq!(
                run(
                    &mut dispatcher,
                    &mut memory,
                    CLOSE,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }

        // --- Case 4: Copied-up upper file, O_RDWR | O_CREAT | O_TRUNC reopen, unlinked in TOCTOU window ---
        let lower_ino_4 = path_ino(&mut dispatcher, &mut memory, 0x41c0);
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                RENAMEAT,
                [fdcwd, 0x41c0, fdcwd, 0x4200, 0, 0]
            ),
            0
        );
        let fd4 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x4200, LINUX_O_RDWR, 0, 0, 0],
        );
        assert!(fd4 >= 0);

        let fired4 = Arc::new(AtomicBool::new(false));
        let fired4_hook = Arc::clone(&fired4);
        let reopened4 = {
            let _guard = ReopenBeforeOpenHookGuard::install(move |fs, target_path| {
                assert_eq!(target_path, "/etc/race_unlink");
                fired4_hook.store(true, Ordering::SeqCst);
                use carrick_vfs::Vfs as _;
                fs.fs
                    .rootfs_vfs
                    .unlink("/etc/race_unlink")
                    .expect("racing unlink of /etc/race_unlink must succeed");
            });
            reopen_proc_fd(
                &mut dispatcher,
                &mut memory,
                fd4,
                LINUX_O_RDWR | LINUX_O_CREAT | LINUX_O_TRUNC,
            )
        };
        assert!(fired4.load(Ordering::SeqCst), "TOCTOU seam 4 did not fire");
        assert!(
            reopened4 >= 0,
            "TOCTOU unlink fallback reopen failed: {reopened4}"
        );
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, reopened4),
            lower_ino_4
        );
        // Must NOT have recreated /etc/race_unlink via O_CREAT.
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                NEWFSTATAT,
                [fdcwd, 0x4200, stat_buf, 0, 0, 0]
            ),
            LINUX_ENOENT.guest_retval()
        );
        for fd in [reopened4, fd4] {
            assert_eq!(
                run(
                    &mut dispatcher,
                    &mut memory,
                    CLOSE,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }

        // --- Case 5: Still-linked lower file, O_RDWR | O_TRUNC reopen (no race) copies up + truncates ---
        let lower_ino_5 = path_ino(&mut dispatcher, &mut memory, 0x4240);
        let fd5 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x4240, LINUX_O_RDONLY, 0, 0, 0],
        );
        assert!(fd5 >= 0);
        let reopened5 = reopen_proc_fd(
            &mut dispatcher,
            &mut memory,
            fd5,
            LINUX_O_RDWR | LINUX_O_TRUNC,
        );
        assert!(
            reopened5 >= 0,
            "still-linked lower O_RDWR|O_TRUNC reopen must copy up, got {reopened5}"
        );
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, reopened5),
            lower_ino_5
        );
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                WRITE,
                [reopened5 as u64, 0x4340, 2, 0, 0, 0]
            ),
            2
        );
        let check5 = run(
            &mut dispatcher,
            &mut memory,
            OPENAT,
            [fdcwd, 0x4240, LINUX_O_RDONLY, 0, 0, 0],
        );
        assert!(check5 >= 0);
        assert_eq!(
            fd_fstat_ino(&mut dispatcher, &mut memory, check5),
            lower_ino_5
        );
        assert_eq!(read_fd(&mut dispatcher, &mut memory, check5), b"ZZ");
        assert_eq!(
            std::fs::read(lower.path().join("etc/still_linked_trunc")).unwrap(),
            b"00-lower-trunc-body"
        );
        for fd in [check5, reopened5, fd5] {
            assert_eq!(
                run(
                    &mut dispatcher,
                    &mut memory,
                    CLOSE,
                    [fd as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
        }
    }
}
