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

enum ReopenAction {
    ByPath {
        target_path: String,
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

    /// True when `path` is a linked guest path whose current VFS target still
    /// resolves to the exact same host `(dev, ino)` and pinned `guest_ino` as
    /// the held `raw_fd`. When true, reopening `/proc/self/fd/N` by path opens
    /// the same object and runs normal copy-up on a writable reopen of a lower
    /// file. When false (unlinked, renamed over, or replaced), callers must use
    /// the held host handle (`prepare_reopen_copy`) so they never open a
    /// different file.
    fn host_path_matches_held_identity(
        &self,
        path: &str,
        raw_fd: i32,
        base: &OpenDescriptionBase,
    ) -> bool {
        if fd_table::is_anon_overlay_path(path) {
            return false;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
            return false;
        }
        let held_host = carrick_vfs::InodeIdentity::new(st.st_dev as u64, st.st_ino as u64);
        let held_guest_ino = base.guest_ino().unwrap_or_else(|| {
            self.fs
                .rootfs_vfs
                .guest_ino_for_host(held_host.dev, held_host.ino)
                .unwrap_or(held_host.ino)
        });
        let Some(path_host) = self.fs.rootfs_vfs.path_inode_identity(path) else {
            return false;
        };
        if path_host != held_host {
            return false;
        }
        let path_guest_ino = self
            .fs
            .rootfs_vfs
            .guest_ino_for_host(path_host.dev, path_host.ino)
            .unwrap_or(path_host.ino);
        path_guest_ino == held_guest_ino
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
        let Some(mut open) = crate::kernel::FileDescription::write_for_io(&open_file.description)
        else {
            *reservation = None;
            return Ok(self.duplicate_fd(n, 0, fd_flags));
        };
        let _ = &mut *open;
        let open_ref = &*open;
        let action = match open_ref {
            OpenDescription::HostFile {
                host_fd,
                metadata,
                base,
                ..
            } => {
                let target_path = metadata.path.to_string_lossy();
                if self.host_path_matches_held_identity(&target_path, host_fd.raw(), base) {
                    ReopenAction::ByPath {
                        target_path: target_path.into_owned(),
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
                    && self.host_path_matches_held_identity(path, raw_fd, base)
                {
                    ReopenAction::ByPath {
                        target_path: path.clone(),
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
            },
            OpenDescription::SyntheticFile { path, .. } => ReopenAction::ByPath {
                target_path: path.clone(),
            },
            _ => {
                self.prepare_reopen_copy(open_ref, open_file.description.common(), flags, fd_flags)
            }
        };
        drop(open);

        match action {
            ReopenAction::ByPath { target_path } => {
                *reservation = None;
                self.open_at_path_string(
                    context,
                    registry,
                    OpenAtArgs {
                        dirfd: LINUX_AT_FDCWD,
                        path: &target_path,
                        flags,
                        mode: 0,
                    },
                    reporter,
                )
                .map_err(|e| match e {
                    DispatchError::Errno(errno) => errno,
                    _ => LINUX_EFAULT,
                })
            }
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
