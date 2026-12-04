//! Filesystem syscall dispatch tests.
//!
//! Split out of the former tests/syscall_dispatch.rs monolith. Shared imports,
//! constants, and helpers live in tests/common/syscall_support.rs.

// clippy's allow-unwrap-in-tests heuristic does not cover helper functions in
// integration test crates. The no-panic gate targets production code.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "common/syscall_support.rs"]
mod support;

use carrick_kernel::linux_abi::{LINUX_AT_FDCWD, LINUX_AT_REMOVEDIR, LINUX_O_CREAT, LINUX_O_RDWR};
use carrick_vfs::BindVfs;
#[cfg(target_os = "macos")]
use carrick_vfs::fs_backend::HostFsBackend;
use support::*;

#[test]
fn inotify_init1_splits_status_and_descriptor_flags() {
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    let mut run = |d: &mut SyscallDispatcher, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            &mut memory,
            &reporter,
        )
        .unwrap()
    };

    for (name, flags, expected_status, expected_descriptor) in [
        ("default", 0, 0, 0),
        ("nonblock", LINUX_O_NONBLOCK, LINUX_O_NONBLOCK, 0),
        ("cloexec", LINUX_O_CLOEXEC, 0, LINUX_FD_CLOEXEC),
        (
            "both",
            LINUX_O_NONBLOCK | LINUX_O_CLOEXEC,
            LINUX_O_NONBLOCK,
            LINUX_FD_CLOEXEC,
        ),
    ] {
        let fd = match run(&mut dispatcher, 26, [flags, 0, 0, 0, 0, 0]) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("inotify_init1({name}): {other:?}"),
        };

        assert_eq!(
            run(&mut dispatcher, 25, [fd, LINUX_F_GETFL, 0, 0, 0, 0]),
            DispatchOutcome::Returned {
                value: expected_status as i64
            },
            "inotify_init1({name}) F_GETFL"
        );
        assert_eq!(
            run(&mut dispatcher, 25, [fd, LINUX_F_GETFD, 0, 0, 0, 0]),
            DispatchOutcome::Returned {
                value: expected_descriptor as i64
            },
            "inotify_init1({name}) F_GETFD"
        );
        assert_eq!(
            run(&mut dispatcher, 57, [fd, 0, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 },
            "close inotify_init1({name}) descriptor"
        );
    }
}

#[test]
fn inotify_init_add_watch_read_dispatch_plumbing() {
    // The event mechanism itself is unit-tested against a real vnode in
    // src/inotify.rs; here we verify the syscall plumbing at the dispatch seam,
    // INCLUDING the dispatch-layer event synthesis that works even on the
    // in-memory backend (no host vnode): the watch is a virtual one fed by the
    // open/write/read hooks, so a write through the dispatcher enqueues an
    // IN_MODIFY the guest can read back. The old behavior (ENOSPC for in-memory
    // watches) was the bug this fixes.
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_MODIFY: u64 = 0x2;
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"hi\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    // inotify_init1(IN_NONBLOCK) -> a fresh fd >= 3.
    let ifd = match run(
        &mut dispatcher,
        &mut memory,
        26,
        [IN_NONBLOCK, 0, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => {
            assert!(value >= 3, "init1 fd {value}");
            value as u64
        }
        other => panic!("inotify_init1: {other:?}"),
    };

    // read with no events queued -> EAGAIN (11).
    assert_eq!(
        run(&mut dispatcher, &mut memory, 63, [ifd, 0x4100, 64, 0, 0, 0]),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(11)
        }
    );

    // add_watch on an existing in-memory path -> a valid wd (>= 1). The
    // dispatch-layer registry backs the watch even without a host vnode.
    memory.write_bytes(0x4200, b"/etc/motd\0").unwrap();
    let wd = match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x4200, IN_MODIFY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => {
            assert!(value >= 1, "add_watch wd {value}");
            value
        }
        other => panic!("add_watch on existing path: {other:?}"),
    };

    // Open the watched file O_RDWR and write to it through the dispatcher; the
    // write hook synthesizes IN_MODIFY into the inotify queue.
    let wfd = match run(
        &mut dispatcher,
        &mut memory,
        56, // openat
        [LINUX_AT_FDCWD, 0x4200, LINUX_O_RDWR, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("openat watched file: {other:?}"),
    };
    memory.write_bytes(0x4380, b"xyz").unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, 64, [wfd, 0x4380, 3, 0, 0, 0]),
        DispatchOutcome::Returned { value: 3 },
        "write 3 bytes to the watched file"
    );

    // read the inotify fd: one IN_MODIFY record for wd, no name (len 0).
    match run(
        &mut dispatcher,
        &mut memory,
        63,
        [ifd, 0x4100, 256, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => {
            assert!(
                value as usize >= 16,
                "expected an inotify_event, got {value}"
            );
            let rec = memory.read_bytes(0x4100, 16).unwrap();
            let got_wd = i32::from_ne_bytes(rec[0..4].try_into().unwrap());
            let mask = u32::from_ne_bytes(rec[4..8].try_into().unwrap());
            assert_eq!(got_wd as i64, wd, "record wd matches the watch");
            assert_eq!(
                mask, IN_MODIFY as u32,
                "IN_MODIFY synthesized for the write"
            );
        }
        other => panic!("read inotify after write: {other:?}"),
    }

    // add_watch on a nonexistent path -> ENOENT (2).
    memory.write_bytes(0x4280, b"/no/such\0").unwrap();
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            27,
            [ifd, 0x4280, IN_MODIFY, 0, 0, 0]
        ),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );

    // add_watch on an empty path -> ENOENT (2); unlike fstatat-style metadata
    // syscalls, inotify_add_watch has no AT_EMPTY_PATH form.
    memory.write_bytes(0x4300, b"\0").unwrap();
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            27,
            [ifd, 0x4300, IN_MODIFY, 0, 0, 0]
        ),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );

    // rm_watch of an unknown wd -> EINVAL (22).
    assert_eq!(
        run(&mut dispatcher, &mut memory, 28, [ifd, 99, 0, 0, 0, 0]),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );

    // add_watch / rm_watch on a non-inotify fd -> EINVAL (22).
    assert_eq!(
        run(&mut dispatcher, &mut memory, 28, [0, 1, 0, 0, 0, 0]),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );
}

#[test]
fn inotify_add_watch_under_bind_mount_uses_host_vnode() {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_MODIFY: u64 = 0x2;
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-bindwatch")).unwrap();
    std::fs::write(
        scratch.path().join("nodejs-bindwatch/watch_file"),
        b"watch payload",
    )
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindwatch/watch_file\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    let ifd = match run(
        &mut dispatcher,
        &mut memory,
        26,
        [IN_NONBLOCK, 0, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("inotify_init1: {other:?}"),
    };
    match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x4000, IN_MODIFY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => assert!(value >= 1, "watch descriptor {value}"),
        other => panic!("inotify_add_watch: {other:?}"),
    }
    // Modify the watched file THROUGH the dispatcher (the real guest path the
    // inotify synthesis hooks observe), not via an out-of-band host write.
    let wfd = match run(
        &mut dispatcher,
        &mut memory,
        56,
        [LINUX_AT_FDCWD, 0x4000, LINUX_O_RDWR, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("openat watched file: {other:?}"),
    };
    memory.write_bytes(0x4180, b"changed payload").unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, 64, [wfd, 0x4180, 15, 0, 0, 0]),
        DispatchOutcome::Returned { value: 15 }
    );
    match run(&mut dispatcher, &mut memory, 63, [ifd, 0x4100, 64, 0, 0, 0]) {
        DispatchOutcome::Returned { value } => {
            assert!(value >= 16, "inotify bytes {value}");
            let mask = u32::from_ne_bytes(
                memory.read_bytes(0x4100 + 4, 4).unwrap()[..]
                    .try_into()
                    .unwrap(),
            );
            assert_eq!(mask, IN_MODIFY as u32, "IN_MODIFY for the dispatched write");
        }
        other => panic!("inotify read after dispatched write: {other:?}"),
    }
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn bind_mount_cwd_relative_stat_open_mkdir_and_inotify_use_host_tree() {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_MODIFY: u64 = 0x2;
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-bindcwd")).unwrap();
    std::fs::write(
        scratch.path().join("nodejs-bindcwd/watch_file"),
        b"watch payload",
    )
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x800]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindcwd\0")
        .unwrap();
    memory.write_bytes(0x4040, b"child\0").unwrap();
    memory.write_bytes(0x4060, b"child/file.txt\0").unwrap();
    memory.write_bytes(0x4080, b".\0").unwrap();
    memory.write_bytes(0x40a0, b"watch_file\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    assert_eq!(
        run(&mut dispatcher, &mut memory, 49, [0x4000, 0, 0, 0, 0, 0],),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4040, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(scratch.path().join("nodejs-bindcwd/child").is_dir());
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            56,
            [
                LINUX_AT_FDCWD,
                0x4060,
                LINUX_O_CREAT | LINUX_O_RDWR,
                0o644,
                0,
                0,
            ],
        ),
        DispatchOutcome::Returned { value: 3 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 57, [3, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(
        scratch
            .path()
            .join("nodejs-bindcwd/child/file.txt")
            .is_file()
    );

    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            79,
            [LINUX_AT_FDCWD, 0x4060, 0x4200, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    let stat = read_stat(&memory, 0x4200);
    assert_eq!(stat.st_mode & LINUX_S_IFMT, LINUX_S_IFREG);

    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            291,
            [
                LINUX_AT_FDCWD,
                0x4080,
                0,
                LINUX_STATX_BASIC_STATS as u64,
                0x4300,
                0,
            ],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    let statx = read_statx(&memory, 0x4300);
    assert_eq!(statx.stx_mode as u32 & LINUX_S_IFMT, LINUX_S_IFDIR);

    let ifd = match run(
        &mut dispatcher,
        &mut memory,
        26,
        [IN_NONBLOCK, 0, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("inotify_init1: {other:?}"),
    };
    match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x40a0, IN_MODIFY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => assert!(value >= 1, "file wd {value}"),
        other => panic!("relative inotify_add_watch file: {other:?}"),
    }
    match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x4080, IN_MODIFY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => assert!(value >= 1, "dir wd {value}"),
        other => panic!("relative inotify_add_watch cwd: {other:?}"),
    }
    // Modify the watched file through the dispatcher (real guest path) — open
    // the cwd-relative "watch_file" and write to it.
    let wfd = match run(
        &mut dispatcher,
        &mut memory,
        56,
        [LINUX_AT_FDCWD, 0x40a0, LINUX_O_RDWR, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("openat watch_file: {other:?}"),
    };
    memory.write_bytes(0x4480, b"changed payload").unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, 64, [wfd, 0x4480, 15, 0, 0, 0]),
        DispatchOutcome::Returned { value: 15 }
    );
    match run(&mut dispatcher, &mut memory, 63, [ifd, 0x4400, 64, 0, 0, 0]) {
        DispatchOutcome::Returned { value } => assert!(value >= 16, "inotify bytes {value}"),
        other => panic!("relative inotify read after dispatched write: {other:?}"),
    }

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn bind_mount_directory_inotify_reports_child_file_write_name() {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_MODIFY: u64 = 0x2;
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-binddirwatch")).unwrap();
    std::fs::write(
        scratch.path().join("nodejs-binddirwatch/watch_file"),
        b"watch payload",
    )
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-binddirwatch\0")
        .unwrap();
    memory.write_bytes(0x4040, b".\0").unwrap();
    memory.write_bytes(0x4060, b"watch_file\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    assert_eq!(
        run(&mut dispatcher, &mut memory, 49, [0x4000, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    let ifd = match run(
        &mut dispatcher,
        &mut memory,
        26,
        [IN_NONBLOCK, 0, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("inotify_init1: {other:?}"),
    };
    match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x4040, IN_MODIFY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => assert!(value >= 1, "dir wd {value}"),
        other => panic!("directory inotify_add_watch: {other:?}"),
    }
    // Modify the child file through the dispatcher (the real guest path): the
    // write hook reports IN_MODIFY to the DIRECTORY watch with the child's name.
    let wfd = match run(
        &mut dispatcher,
        &mut memory,
        56,
        [LINUX_AT_FDCWD, 0x4060, LINUX_O_RDWR, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("openat child watch_file: {other:?}"),
    };
    memory.write_bytes(0x4180, b"changed payload").unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, 64, [wfd, 0x4180, 15, 0, 0, 0]),
        DispatchOutcome::Returned { value: 15 }
    );
    match run(
        &mut dispatcher,
        &mut memory,
        63,
        [ifd, 0x4100, 128, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => assert!(value >= 28, "inotify bytes {value}"),
        other => panic!("directory inotify read after child write: {other:?}"),
    }
    let event = memory.read_bytes(0x4100, 32).unwrap();
    let mask = u32::from_ne_bytes(event[4..8].try_into().unwrap());
    assert_eq!(mask, IN_MODIFY as u32, "IN_MODIFY on the directory watch");
    let name_len = u32::from_ne_bytes(event[12..16].try_into().unwrap()) as usize;
    assert!(name_len >= "watch_file\0".len(), "name len {name_len}");
    assert_eq!(&event[16..16 + "watch_file".len()], b"watch_file");
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn getdents64_lists_rootfs_directory_entries() {
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"rootfs says hello\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x500]);
    memory.write_bytes(0x4000, b"/etc\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    56,
                    SyscallArgs::from([(-100_i64) as u64, 0x4000, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 3 }
    );

    let outcome = dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(61, SyscallArgs::from([3, 0x4100, 0x100, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .unwrap();
    let DispatchOutcome::Returned { value } = outcome else {
        panic!("expected getdents64 success, got {outcome:?}");
    };
    // A real Linux directory lists `.` and `..` first, then its entries, so the
    // listing is the three records ., .., motd.
    assert!(value as usize > LINUX_DIRENT64_HEADER_SIZE + "motd".len());

    let dirent = memory.read_bytes(0x4100, value as usize).unwrap();
    // Parse every dirent64 record and collect (name, d_type).
    let mut entries: Vec<(String, u8)> = Vec::new();
    let mut off = 0usize;
    while off < dirent.len() {
        let (header, _) = LinuxDirent64Header::read_from_prefix(&dirent[off..]).unwrap();
        let reclen = header.d_reclen as usize;
        assert!(reclen > 0 && off + reclen <= dirent.len());
        let name_start = off + LINUX_DIRENT64_HEADER_SIZE;
        let name_end = dirent[name_start..]
            .iter()
            .position(|byte| *byte == 0)
            .map(|offset| name_start + offset)
            .unwrap();
        entries.push((
            String::from_utf8_lossy(&dirent[name_start..name_end]).into_owned(),
            header.d_type,
        ));
        off += reclen;
    }
    assert!(
        entries
            .iter()
            .any(|(n, t)| n == "." && *t == 4u8 /* DT_DIR */)
    );
    assert!(
        entries
            .iter()
            .any(|(n, t)| n == ".." && *t == 4u8 /* DT_DIR */)
    );
    assert!(
        entries
            .iter()
            .any(|(n, t)| n == "motd" && *t == LINUX_DT_REG)
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(61, SyscallArgs::from([3, 0x4100, 0x100, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
}

#[test]
fn linkat_reports_eexist_enoent_and_links_into_writable_overlay() {
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"linkat fixture\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory.write_bytes(0x4000, b"/etc/motd\0").unwrap();
    memory.write_bytes(0x4020, b"/etc/missing\0").unwrap();
    memory.write_bytes(0x4040, b"/etc/new-link\0").unwrap();
    memory.write_bytes(0x4060, b"\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    37,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4000, (-100_i64) as u64, 0x4000, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(17)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    37,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4000, (-100_i64) as u64, 0x4040, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        // Hard-linking an existing file to a new name lands in the writable
        // overlay (the backend's hard_link), so it succeeds rather than
        // reporting the obsolete read-only EROFS.
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    37,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4020, (-100_i64) as u64, 0x4040, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    37,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4000, (-100_i64) as u64, 0x4060, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    37,
                    SyscallArgs::from([
                        (-100_i64) as u64,
                        0x4000,
                        (-100_i64) as u64,
                        0x4040,
                        0xdead,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn symlinkat_bootstrap_reports_eexist_for_known_links_and_erofs_for_new_paths() {
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"symlinkat fixture\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory.write_bytes(0x4000, b"target\0").unwrap();
    memory.write_bytes(0x4020, b"/etc/motd\0").unwrap();
    memory.write_bytes(0x4040, b"/etc/new-link\0").unwrap();
    memory.write_bytes(0x4060, b"\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    36,
                    SyscallArgs::from([0x4000, (-100_i64) as u64, 0x4020, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(17)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    36,
                    SyscallArgs::from([0x4000, (-100_i64) as u64, 0x4040, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(30)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    36,
                    SyscallArgs::from([0x4060, (-100_i64) as u64, 0x4040, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    36,
                    SyscallArgs::from([0x4000, (-100_i64) as u64, 0x4060, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn renameat_renames_known_sources_into_overlay_and_enoent_otherwise() {
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"renameat fixture\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"/etc/motd\0").unwrap();
    memory.write_bytes(0x4020, b"/etc/motd.bak\0").unwrap();
    memory.write_bytes(0x4040, b"/etc/missing\0").unwrap();
    memory.write_bytes(0x4060, b"\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    38,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4000, (-100_i64) as u64, 0x4020, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        // Renaming an existing rootfs file copies it up into the writable
        // overlay and renames there, so it succeeds rather than the obsolete
        // read-only EROFS.
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    38,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4040, (-100_i64) as u64, 0x4020, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    38,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4060, (-100_i64) as u64, 0x4020, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    38,
                    SyscallArgs::from(
                        [(-100_i64) as u64, 0x4000, (-100_i64) as u64, 0x4060, 0, 0,]
                    ),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn renameat2_exchange_swaps_content_and_rejects_invalid_flag_combos() {
    // renameat201/renameat202: RENAME_EXCHANGE (flag 2) atomically swaps two
    // EXISTING entries, content and mode following the entry; a missing target
    // is ENOENT; RENAME_NOREPLACE|RENAME_EXCHANGE and RENAME_WHITEOUT|
    // RENAME_EXCHANGE are EINVAL.
    const RENAME_EXCHANGE: u64 = 2;
    const RENAME_NOREPLACE: u64 = 1;
    const RENAME_WHITEOUT: u64 = 4;
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([
        ("a.txt", b"content-A".as_slice()),
        ("b.txt", b"BB".as_slice()),
    ]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/a.txt\0").unwrap();
    memory.write_bytes(0x4020, b"/b.txt\0").unwrap();
    memory.write_bytes(0x4040, b"/missing.txt\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    // RENAME_EXCHANGE with a missing target → ENOENT.
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            276,
            [
                LINUX_AT_FDCWD,
                0x4000,
                LINUX_AT_FDCWD,
                0x4040,
                RENAME_EXCHANGE,
                0
            ]
        ),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    // Mutually-exclusive flag combos → EINVAL.
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            276,
            [
                LINUX_AT_FDCWD,
                0x4000,
                LINUX_AT_FDCWD,
                0x4020,
                RENAME_EXCHANGE | RENAME_NOREPLACE,
                0
            ]
        ),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            276,
            [
                LINUX_AT_FDCWD,
                0x4000,
                LINUX_AT_FDCWD,
                0x4020,
                RENAME_EXCHANGE | RENAME_WHITEOUT,
                0
            ]
        ),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );

    // The swap itself: a.txt <-> b.txt.
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            276,
            [
                LINUX_AT_FDCWD,
                0x4000,
                LINUX_AT_FDCWD,
                0x4020,
                RENAME_EXCHANGE,
                0
            ]
        ),
        DispatchOutcome::Returned { value: 0 }
    );

    // /a.txt now holds "BB"; /b.txt now holds "content-A".
    let read_all = |d: &mut SyscallDispatcher, m: &mut LinearMemory, path_ptr: u64| -> Vec<u8> {
        let fd = match run(d, m, 56, [(-100_i64) as u64, path_ptr, 0, 0, 0, 0]) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("openat: {other:?}"),
        };
        let n = match run(d, m, 63, [fd, 0x4800, 64, 0, 0, 0]) {
            DispatchOutcome::Returned { value } => value as usize,
            other => panic!("read: {other:?}"),
        };
        let out = m.read_bytes(0x4800, n).unwrap();
        run(d, m, 57, [fd, 0, 0, 0, 0, 0]);
        out
    };
    assert_eq!(read_all(&mut dispatcher, &mut memory, 0x4000), b"BB");
    assert_eq!(read_all(&mut dispatcher, &mut memory, 0x4020), b"content-A");

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn unlinkat_removes_files_on_overlay_and_validates_directory_kind() {
    const AT_REMOVEDIR: u64 = 0x200;
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar_with_links(
        [
            ("etc/motd", b"unlinkat fixture\n".as_slice()),
            ("etc/conf.d/.gitkeep", b"".as_slice()),
        ],
        [],
    ))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"/etc/motd\0").unwrap();
    memory.write_bytes(0x4020, b"/etc/conf.d\0").unwrap();
    memory.write_bytes(0x4040, b"/etc/missing\0").unwrap();
    memory.write_bytes(0x4060, b"\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    // unlinkat(AT_REMOVEDIR) on a regular file is ENOTDIR (checked while motd
    // still exists, before the destructive unlink below).
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4000, AT_REMOVEDIR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(20)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4000, 0, 0, 0, 0])
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        // Unlinking an existing file records a whiteout/tombstone in the
        // writable overlay and succeeds, instead of the obsolete read-only
        // EROFS.
        DispatchOutcome::Returned { value: 0 }
    );
    // unlinkat without AT_REMOVEDIR on a directory is EISDIR.
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4020, 0, 0, 0, 0])
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(21)
        }
    );
    // rmdir of a non-empty directory (/etc/conf.d holds .gitkeep) is ENOTEMPTY,
    // matching real Linux on the writable overlay (no longer read-only EROFS).
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4020, AT_REMOVEDIR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(39)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4040, 0, 0, 0, 0])
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4060, 0, 0, 0, 0])
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([(-100_i64) as u64, 0x4000, 0xdead, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(22)
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn mknodat_returns_eexist_for_known_paths_and_creates_in_overlay_otherwise() {
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"mknodat fixture\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory.write_bytes(0x4000, b"/etc/motd\0").unwrap();
    memory.write_bytes(0x4020, b"/etc/new-node\0").unwrap();
    memory.write_bytes(0x4040, b"\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    33,
                    SyscallArgs::from([(-100_i64) as u64, 0x4000, 0o100644, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(17)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    33,
                    SyscallArgs::from([(-100_i64) as u64, 0x4020, 0o100644, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        // mknod with an S_IFREG (regular-file) mode on a new path materialises
        // an empty file in the writable overlay and succeeds, rather than the
        // obsolete read-only EROFS.
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    33,
                    SyscallArgs::from([(-100_i64) as u64, 0x4040, 0o100644, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn mkdirat_returns_eexist_for_known_paths_and_creates_in_overlay_otherwise() {
    let rootfs = RootFs::from_layers([LayerSource::TarGz(gzip_tar([(
        "etc/motd",
        b"mkdirat fixture\n".as_slice(),
    )]))])
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory.write_bytes(0x4000, b"/etc/motd\0").unwrap();
    memory.write_bytes(0x4020, b"/etc/new-dir\0").unwrap();
    memory.write_bytes(0x4040, b"\0").unwrap();
    memory.write_bytes(0x4060, b"/proc/self/maps\0").unwrap();
    memory.write_bytes(0x4080, b"relative/dir\0").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([(-100_i64) as u64, 0x4000, 0o755, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(17)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([(-100_i64) as u64, 0x4060, 0o755, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(17)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([(-100_i64) as u64, 0x4020, 0o755, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        // mkdir on a new path under an existing parent creates the directory in
        // the writable overlay and succeeds, rather than the obsolete EROFS.
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([(-100_i64) as u64, 0x4040, 0o755, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(2)
        }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(34, SyscallArgs::from([99, 0x4080, 0o755, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Errno {
            errno: LinuxErrno::new(9)
        }
    );

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn mkdirat_under_bind_mount_creates_host_directory_for_openat_children() {
    let scratch = tempfile::TempDir::new().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory.write_bytes(0x4000, b"/tmp/nodejs-bindcp\0").unwrap();
    memory
        .write_bytes(0x4020, b"/tmp/nodejs-bindcp/test\0")
        .unwrap();
    memory
        .write_bytes(0x4060, b"/tmp/nodejs-bindcp/test/file.txt\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, 0o700, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4020, 0o755, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(scratch.path().join("nodejs-bindcp/test").is_dir());

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    56,
                    SyscallArgs::from([
                        LINUX_AT_FDCWD,
                        0x4060,
                        LINUX_O_CREAT | LINUX_O_RDWR,
                        0o644,
                        0,
                        0,
                    ]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 3 }
    );
    assert!(scratch.path().join("nodejs-bindcp/test/file.txt").is_file());
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(57, SyscallArgs::from([3, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(35, SyscallArgs::from([LINUX_AT_FDCWD, 0x4060, 0, 0, 0, 0]),),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(!scratch.path().join("nodejs-bindcp/test/file.txt").exists());
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    35,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4020, LINUX_AT_REMOVEDIR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(!scratch.path().join("nodejs-bindcp/test").exists());
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn bind_mount_create_stamps_guest_owner_on_files_and_directories() {
    let scratch = tempfile::TempDir::new().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindowner\0")
        .unwrap();
    memory
        .write_bytes(0x4040, b"/tmp/nodejs-bindowner/file.txt\0")
        .unwrap();
    memory
        .write_bytes(0x4080, b"/tmp/nodejs-bindowner/dir\0")
        .unwrap();

    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    assert_eq!(
        run(&mut dispatcher, &mut memory, 144, [1001, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 146, [1000, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4000, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4080, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            56,
            [
                LINUX_AT_FDCWD,
                0x4040,
                LINUX_O_CREAT | LINUX_O_RDWR,
                0o644,
                0,
                0,
            ],
        ),
        DispatchOutcome::Returned { value: 3 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 57, [3, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );

    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            79,
            [LINUX_AT_FDCWD, 0x4040, 0x4100, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    let file_stat = read_stat(&memory, 0x4100);
    let file_uid = file_stat.st_uid;
    let file_gid = file_stat.st_gid;
    assert_eq!(file_uid, 1000);
    assert_eq!(file_gid, 1001);

    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            79,
            [LINUX_AT_FDCWD, 0x4080, 0x4200, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    let dir_stat = read_stat(&memory, 0x4200);
    let dir_uid = dir_stat.st_uid;
    let dir_gid = dir_stat.st_gid;
    assert_eq!(dir_uid, 1000);
    assert_eq!(dir_gid, 1001);

    assert!(scratch.path().join("nodejs-bindowner/file.txt").is_file());
    assert!(scratch.path().join("nodejs-bindowner/dir").is_dir());
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn bind_mount_directory_inotify_reports_created_child_name() {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_MODIFY: u64 = 0x2;
    const IN_CREATE: u64 = 0x100;
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-bindcreate")).unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-bindcreate/watch_dir")).unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x800]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindcreate/watch_dir\0")
        .unwrap();
    memory
        .write_bytes(0x4040, b"/tmp/nodejs-bindcreate/watch_dir/fsevent-0\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    let ifd = match run(
        &mut dispatcher,
        &mut memory,
        26,
        [IN_NONBLOCK, 0, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("inotify_init1: {other:?}"),
    };
    let wd = match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x4000, IN_MODIFY | IN_CREATE, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("directory inotify_add_watch: {other:?}"),
    };
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            56,
            [
                LINUX_AT_FDCWD,
                0x4040,
                LINUX_O_CREAT | LINUX_O_RDWR,
                0o644,
                0,
                0,
            ],
        ),
        DispatchOutcome::Returned { value: 4 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 57, [4, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );

    let n = match run(
        &mut dispatcher,
        &mut memory,
        63,
        [ifd, 0x4200, 128, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as usize,
        other => panic!("directory inotify read after child create: {other:?}"),
    };
    assert!(n >= 28, "inotify bytes {n}");
    let event = memory.read_bytes(0x4200, n).unwrap();
    let got_wd = i32::from_ne_bytes(event[0..4].try_into().unwrap());
    assert_eq!(got_wd, wd);
    let name_len = u32::from_ne_bytes(event[12..16].try_into().unwrap()) as usize;
    assert!(name_len >= "fsevent-0\0".len(), "name len {name_len}");
    let name = &event[16..16 + "fsevent-0".len()];
    assert_eq!(name, b"fsevent-0");

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

// `HostFsBackend` (the `--fs host` cap-std backend) is macOS-only; gate the
// host-overlay inotify test to match its import so the fleet compiles.
#[cfg(target_os = "macos")]
#[test]
fn host_overlay_directory_inotify_reports_created_child_name() {
    const IN_NONBLOCK: u64 = 0o4000;
    const IN_MODIFY: u64 = 0x2;
    const IN_CREATE: u64 = 0x100;
    let scratch_root = tempfile::TempDir::new().unwrap();
    let backend = HostFsBackend::new_in(scratch_root.path()).unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x800]);
    memory.write_bytes(0x4000, b"/nodejs-hostcreate\0").unwrap();
    memory
        .write_bytes(0x4040, b"/nodejs-hostcreate/watch_dir\0")
        .unwrap();
    memory
        .write_bytes(0x4080, b"/nodejs-hostcreate/watch_dir/fsevent-0\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4000, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4040, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );

    let ifd = match run(
        &mut dispatcher,
        &mut memory,
        26,
        [IN_NONBLOCK, 0, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("inotify_init1: {other:?}"),
    };
    let wd = match run(
        &mut dispatcher,
        &mut memory,
        27,
        [ifd, 0x4040, IN_MODIFY | IN_CREATE, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("directory inotify_add_watch: {other:?}"),
    };
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            56,
            [
                LINUX_AT_FDCWD,
                0x4080,
                LINUX_O_CREAT | LINUX_O_RDWR,
                0o644,
                0,
                0,
            ],
        ),
        DispatchOutcome::Returned { value: 4 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 57, [4, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );

    let n = match run(
        &mut dispatcher,
        &mut memory,
        63,
        [ifd, 0x4200, 128, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as usize,
        other => panic!("directory inotify read after child create: {other:?}"),
    };
    assert!(n >= 28, "inotify bytes {n}");
    let event = memory.read_bytes(0x4200, n).unwrap();
    let got_wd = i32::from_ne_bytes(event[0..4].try_into().unwrap());
    assert_eq!(got_wd, wd);
    let name_len = u32::from_ne_bytes(event[12..16].try_into().unwrap()) as usize;
    assert!(name_len >= "fsevent-0\0".len(), "name len {name_len}");
    let name = &event[16..16 + "fsevent-0".len()];
    assert_eq!(name, b"fsevent-0");

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn bind_mount_repeated_relative_stat_after_guest_mkdir_uses_host_tree() {
    let scratch = tempfile::TempDir::new().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x800]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindstat\0")
        .unwrap();
    memory.write_bytes(0x4040, b"test_dir\0").unwrap();

    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    assert_eq!(
        run(&mut dispatcher, &mut memory, 144, [1001, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 146, [1000, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4000, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(&mut dispatcher, &mut memory, 49, [0x4000, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4040, 0o755, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(scratch.path().join("nodejs-bindstat/test_dir").is_dir());

    for _ in 0..300 {
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                79,
                [LINUX_AT_FDCWD, 0x4040, 0x4200, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 0 }
        );
        let stat = read_stat(&memory, 0x4200);
        let mode = stat.st_mode;
        let uid = stat.st_uid;
        let gid = stat.st_gid;
        assert_eq!(mode & LINUX_S_IFMT, LINUX_S_IFDIR);
        assert_eq!(uid, 1000);
        assert_eq!(gid, 1001);
    }

    for _ in 0..300 {
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                291,
                [
                    LINUX_AT_FDCWD,
                    0x4040,
                    0,
                    LINUX_STATX_BASIC_STATS as u64,
                    0x4380,
                    0,
                ],
            ),
            DispatchOutcome::Returned { value: 0 }
        );
        let statx = read_statx(&memory, 0x4380);
        let mode = statx.stx_mode;
        let uid = statx.stx_uid;
        let gid = statx.stx_gid;
        assert_eq!(mode as u32 & LINUX_S_IFMT, LINUX_S_IFDIR);
        assert_eq!(uid, 1000);
        assert_eq!(gid, 1001);
    }

    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn renameat_under_bind_mount_moves_host_entries() {
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-bindmv")).unwrap();
    std::fs::write(
        scratch.path().join("nodejs-bindmv/old.txt"),
        b"rename payload",
    )
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindmv/old.txt\0")
        .unwrap();
    memory
        .write_bytes(0x4040, b"/tmp/nodejs-bindmv/new.txt\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    38,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4040, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(!scratch.path().join("nodejs-bindmv/old.txt").exists());
    assert_eq!(
        std::fs::read(scratch.path().join("nodejs-bindmv/new.txt")).unwrap(),
        b"rename payload"
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn symlinkat_and_readlinkat_under_bind_mount_use_host_tree() {
    let scratch = tempfile::TempDir::new().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"target-name\0").unwrap();
    memory.write_bytes(0x4020, b"/tmp/nodejs-bindln\0").unwrap();
    memory
        .write_bytes(0x4060, b"/tmp/nodejs-bindln/link\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    34,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4020, 0o755, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    36,
                    SyscallArgs::from([0x4000, LINUX_AT_FDCWD, 0x4060, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        std::fs::read_link(scratch.path().join("nodejs-bindln/link")).unwrap(),
        std::path::PathBuf::from("target-name")
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    78,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4060, 0x4100, 64, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 11 }
    );
    assert_eq!(memory.read_bytes(0x4100, 11).unwrap(), b"target-name");
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn linkat_and_unlinkat_under_bind_mount_use_host_tree() {
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(scratch.path().join("nodejs-bindhard")).unwrap();
    std::fs::write(
        scratch.path().join("nodejs-bindhard/source.txt"),
        b"hard payload",
    )
    .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x200]);
    memory
        .write_bytes(0x4000, b"/tmp/nodejs-bindhard/source.txt\0")
        .unwrap();
    memory
        .write_bytes(0x4040, b"/tmp/nodejs-bindhard/linked.txt\0")
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        std::path::PathBuf::from("/tmp"),
        Box::new(BindVfs::new("/tmp", scratch.path().to_path_buf(), false)),
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    37,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4040, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        std::fs::read(scratch.path().join("nodejs-bindhard/linked.txt")).unwrap(),
        b"hard payload"
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(35, SyscallArgs::from([LINUX_AT_FDCWD, 0x4040, 0, 0, 0, 0]),),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(!scratch.path().join("nodejs-bindhard/linked.txt").exists());
    assert!(scratch.path().join("nodejs-bindhard/source.txt").exists());
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

/// #3577: the layered root (an immutable lower under a writable upper, the
/// macOS default) answers a rename of a lower-backed directory with EXDEV, as
/// Docker overlay2 does, and keeps the directory's children under the source
/// name. Before the fix the full syscall path materialised an empty target
/// directory and whited out the source, losing every child under both names.
#[test]
fn renameat_of_lower_directory_answers_exdev_and_keeps_children_in_layered_root() {
    const RENAMEAT: u64 = 38;
    const RENAMEAT2: u64 = 276;
    const FACCESSAT: u64 = 48;
    const MKDIRAT: u64 = 34;
    const RENAME_EXCHANGE: u64 = 2;
    let fdcwd = LINUX_AT_FDCWD as u64;
    let lower = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lower.path().join("usr/share/doc/base-files")).unwrap();
    std::fs::create_dir_all(lower.path().join("usr/share/doc/adduser")).unwrap();
    std::fs::write(
        lower.path().join("usr/share/doc/base-files/copyright"),
        b"base-files copyright\n",
    )
    .unwrap();
    std::fs::write(
        lower.path().join("usr/share/doc/adduser/copyright"),
        b"adduser\n",
    )
    .unwrap();
    std::fs::write(lower.path().join("usr/share/doc/README"), b"lower file\n").unwrap();
    std::fs::create_dir_all(lower.path().join("tmp")).unwrap();
    let upper = tempfile::tempdir().unwrap();
    let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap(),
    ));

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let strings: [(u64, &[u8]); 12] = [
        (0x4000, b"/usr/share/doc/base-files\0"),
        (0x4040, b"/usr/share/doc/base-files.moved\0"),
        (0x4080, b"/usr/share/doc/base-files/copyright\0"),
        (0x40c0, b"/usr/share/doc/base-files.moved/copyright\0"),
        (0x4100, b"/usr/share/doc/adduser\0"),
        (0x4140, b"/usr/share/doc/adduser/copyright\0"),
        (0x4180, b"/usr/share/doc/README\0"),
        (0x41c0, b"/usr/share/doc/README.moved\0"),
        (0x4200, b"/tmp/upper-dir\0"),
        (0x4240, b"/tmp/upper-dir.moved\0"),
        (0x4280, b"/usr/share/doc/adduser2\0"),
        (0x42c0, b"/usr/share/doc/adduser/new\0"),
    ];
    for (address, bytes) in strings {
        memory.write_bytes(address, bytes).unwrap();
    }
    let reporter = CompatReporter::default();
    let mut run = |nr: u64, args: [u64; 6]| match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value as i64,
        DispatchOutcome::Errno { errno } => errno.guest_retval(),
        other => panic!("unexpected outcome {other:?}"),
    };
    let rename = |run: &mut dyn FnMut(u64, [u64; 6]) -> i64, from: u64, to: u64| {
        run(RENAMEAT, [fdcwd, from, fdcwd, to, 0, 0])
    };
    let exists = |run: &mut dyn FnMut(u64, [u64; 6]) -> i64, path: u64| {
        run(FACCESSAT, [fdcwd, path, 0, 0, 0, 0])
    };

    // A lower-only directory: EXDEV, the source and its child intact, no
    // target created.
    assert_eq!(rename(&mut run, 0x4000, 0x4040), -18);
    assert_eq!(exists(&mut run, 0x4000), 0);
    assert_eq!(exists(&mut run, 0x4080), 0);
    assert_eq!(exists(&mut run, 0x4040), -2);
    assert_eq!(exists(&mut run, 0x40c0), -2);
    // RENAME_EXCHANGE of a lower directory is the same move: EXDEV.
    assert_eq!(
        run(
            RENAMEAT2,
            [fdcwd, 0x4000, fdcwd, 0x4180, RENAME_EXCHANGE, 0]
        ),
        -18
    );
    assert_eq!(exists(&mut run, 0x4080), 0);
    // A merged directory (an upper child copied in beside lower children)
    // is still lower-backed: EXDEV, and both children survive.
    let created = run(
        56,
        [
            fdcwd,
            0x42c0,
            (LINUX_O_CREAT | LINUX_O_RDWR) as u64,
            0o644,
            0,
            0,
        ],
    );
    assert!(created >= 0, "create upper child: {created}");
    assert_eq!(rename(&mut run, 0x4100, 0x4280), -18);
    assert_eq!(exists(&mut run, 0x4140), 0);
    assert_eq!(exists(&mut run, 0x42c0), 0);
    assert_eq!(exists(&mut run, 0x4280), -2);
    // A lower FILE still renames by copy-up.
    assert_eq!(rename(&mut run, 0x4180, 0x41c0), 0);
    assert_eq!(exists(&mut run, 0x4180), -2);
    assert_eq!(exists(&mut run, 0x41c0), 0);
    // A directory created in the upper still renames.
    assert_eq!(run(MKDIRAT, [fdcwd, 0x4200, 0o755, 0, 0, 0]), 0);
    assert_eq!(rename(&mut run, 0x4200, 0x4240), 0);
    assert_eq!(exists(&mut run, 0x4240), 0);
    assert_eq!(exists(&mut run, 0x4200), -2);
}

/// #3590: renaming a lower file in the layered host root (same directory,
/// across directories, and over an existing lower file) returns 0, preserves
/// the content, mode, and guest `st_ino` (via both `newfstatat` and `fstat`),
/// and makes the old name `ENOENT` without mutating the immutable lower.
#[test]
fn renameat_of_lower_file_keeps_content_and_inode_in_layered_root() {
    const RENAMEAT: u64 = 38;
    const OPENAT: u64 = 56;
    const READ: u64 = 63;
    const CLOSE: u64 = 57;
    const NEWFSTATAT: u64 = 79;
    const FSTAT: u64 = 80;
    let fdcwd = LINUX_AT_FDCWD as u64;
    let lower = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lower.path().join("etc")).unwrap();
    std::fs::create_dir_all(lower.path().join("usr/share/base-files")).unwrap();
    std::fs::create_dir_all(lower.path().join("tmp")).unwrap();
    std::fs::write(lower.path().join("etc/debian_version"), b"13.8\n").unwrap();
    std::fs::write(
        lower.path().join("usr/share/base-files/profile"),
        b"profile-body\n",
    )
    .unwrap();
    std::fs::write(
        lower.path().join("usr/share/base-files/src_over"),
        b"winner-body\n",
    )
    .unwrap();
    std::fs::write(
        lower.path().join("usr/share/base-files/dst_over"),
        b"loser-body\n",
    )
    .unwrap();
    let upper = tempfile::tempdir().unwrap();
    let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap(),
    ));

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x2000]);
    let strings: [(u64, &[u8]); 7] = [
        (0x4000, b"/etc/debian_version\0"),
        (0x4040, b"/etc/dv2\0"),
        (0x4080, b"/usr/share/base-files/profile\0"),
        (0x40c0, b"/tmp/profile.moved\0"),
        (0x4100, b"/usr/share/base-files/src_over\0"),
        (0x4140, b"/usr/share/base-files/dst_over\0"),
        (0x4180, b"/etc/dv3\0"),
    ];
    for (address, bytes) in strings {
        memory.write_bytes(address, bytes).unwrap();
    }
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
    let read_stat =
        |d: &mut SyscallDispatcher, m: &mut LinearMemory, path: u64| -> (i64, u64, i64) {
            let rc = run(d, m, NEWFSTATAT, [fdcwd, path, stat_buf, 0, 0, 0]);
            if rc != 0 {
                return (rc, 0, 0);
            }
            let bytes = m
                .read_bytes(stat_buf, core::mem::size_of::<carrick_abi::LinuxStat>())
                .unwrap();
            let st =
                <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes).unwrap();
            (0, st.st_ino, st.st_size)
        };
    let read_all = |d: &mut SyscallDispatcher, m: &mut LinearMemory, path: u64| -> (Vec<u8>, u64) {
        let fd = run(d, m, OPENAT, [fdcwd, path, 0, 0, 0, 0]);
        assert!(fd >= 0, "open failed: {fd}");
        assert_eq!(run(d, m, FSTAT, [fd as u64, stat_buf, 0, 0, 0, 0]), 0);
        let bytes = m
            .read_bytes(stat_buf, core::mem::size_of::<carrick_abi::LinuxStat>())
            .unwrap();
        let fstat_ino = <carrick_abi::LinuxStat as zerocopy::FromBytes>::read_from_bytes(&bytes)
            .unwrap()
            .st_ino;
        let n = run(d, m, READ, [fd as u64, read_buf, 128, 0, 0, 0]);
        assert!(n >= 0, "read failed: {n}");
        let body = m.read_bytes(read_buf, n as usize).unwrap();
        assert_eq!(run(d, m, CLOSE, [fd as u64, 0, 0, 0, 0, 0]), 0);
        (body, fstat_ino)
    };

    // 1. Same directory.
    let (rc, ino1, sz1) = read_stat(&mut dispatcher, &mut memory, 0x4000);
    assert_eq!(rc, 0);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4000, fdcwd, 0x4040, 0, 0]
        ),
        0
    );
    assert_eq!(read_stat(&mut dispatcher, &mut memory, 0x4000).0, -2);
    let (rc, ino1_after, sz1_after) = read_stat(&mut dispatcher, &mut memory, 0x4040);
    assert_eq!((rc, ino1_after, sz1_after), (0, ino1, sz1));
    let (body1, fstat_ino1) = read_all(&mut dispatcher, &mut memory, 0x4040);
    assert_eq!(body1, b"13.8\n");
    assert_eq!(fstat_ino1, ino1);

    // Subsequent rename of the now-upper file preserves the original lower st_ino.
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4040, fdcwd, 0x4180, 0, 0]
        ),
        0
    );
    assert_eq!(read_stat(&mut dispatcher, &mut memory, 0x4180).1, ino1);

    // 2. Across directories.
    let (rc, ino2, sz2) = read_stat(&mut dispatcher, &mut memory, 0x4080);
    assert_eq!(rc, 0);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4080, fdcwd, 0x40c0, 0, 0]
        ),
        0
    );
    assert_eq!(read_stat(&mut dispatcher, &mut memory, 0x4080).0, -2);
    let (rc, ino2_after, sz2_after) = read_stat(&mut dispatcher, &mut memory, 0x40c0);
    assert_eq!((rc, ino2_after, sz2_after), (0, ino2, sz2));
    let (body2, fstat_ino2) = read_all(&mut dispatcher, &mut memory, 0x40c0);
    assert_eq!(body2, b"profile-body\n");
    assert_eq!(fstat_ino2, ino2);

    // 3. Over an existing lower file.
    let (rc, ino3, sz3) = read_stat(&mut dispatcher, &mut memory, 0x4100);
    assert_eq!(rc, 0);
    let (rc_old_dst, ino_old_dst, _) = read_stat(&mut dispatcher, &mut memory, 0x4140);
    assert_eq!(rc_old_dst, 0);
    assert_ne!(ino3, ino_old_dst);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4100, fdcwd, 0x4140, 0, 0]
        ),
        0
    );
    assert_eq!(read_stat(&mut dispatcher, &mut memory, 0x4100).0, -2);
    let (rc, ino3_after, sz3_after) = read_stat(&mut dispatcher, &mut memory, 0x4140);
    assert_eq!((rc, ino3_after, sz3_after), (0, ino3, sz3));
    let (body3, fstat_ino3) = read_all(&mut dispatcher, &mut memory, 0x4140);
    assert_eq!(body3, b"winner-body\n");
    assert_eq!(fstat_ino3, ino3);

    // Lower directory on disk is untouched.
    assert!(lower.path().join("etc/debian_version").exists());
    assert!(lower.path().join("usr/share/base-files/profile").exists());
    assert!(lower.path().join("usr/share/base-files/src_over").exists());
    assert_eq!(
        std::fs::read(lower.path().join("usr/share/base-files/dst_over")).unwrap(),
        b"loser-body\n"
    );
}

#[test]
fn proc_self_fd_reopen_keeps_original_object_and_guest_inode_after_unlink_and_rename_over() {
    use carrick_abi::{LINUX_O_RDONLY, LINUX_O_RDWR, LINUX_O_TRUNC};
    const UNLINKAT: u64 = 35;
    const RENAMEAT: u64 = 38;
    const OPENAT: u64 = 56;
    const CLOSE: u64 = 57;
    const READ: u64 = 63;
    const WRITE: u64 = 64;
    const NEWFSTATAT: u64 = 79;
    const FSTAT: u64 = 80;
    const STATX: u64 = carrick_abi::syscall::nr::STATX.raw();
    const AT_EMPTY_PATH: u64 = carrick_abi::LINUX_AT_EMPTY_PATH;
    const STATX_INO: u64 = 0x100;
    let fdcwd = LINUX_AT_FDCWD as u64;

    let lower = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lower.path().join("etc")).unwrap();
    std::fs::create_dir_all(lower.path().join("tmp")).unwrap();
    std::fs::write(lower.path().join("etc/unlink_src"), b"unlink-lower-body\n").unwrap();
    std::fs::write(lower.path().join("etc/rename_src"), b"rename-lower-body\n").unwrap();
    std::fs::write(lower.path().join("etc/ro_lower"), b"ro-lower-body\n").unwrap();

    let upper = tempfile::tempdir().unwrap();
    let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap(),
    ));

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x3000]);
    let strings: [(u64, &[u8]); 10] = [
        (0x4000, b"/etc/unlink_src\0"),
        (0x4040, b"/etc/unlink_moved\0"),
        (0x4080, b"/etc/rename_src\0"),
        (0x40c0, b"/etc/rename_moved\0"),
        (0x4100, b"/tmp/replacement\0"),
        (0x4140, b"/etc/ro_lower\0"),
        (0x4180, b"/tmp/ro_replacement\0"),
        (0x41c0, b"\0"),
        (0x4200, b"rrrrrrrr"),
        (0x4240, b"ZZ"),
    ];
    for (address, bytes) in strings {
        memory.write_bytes(address, bytes).unwrap();
    }
    let proc_path_buf = 0x4300u64;
    let stat_buf = 0x5000u64;
    let statx_buf = 0x5100u64;
    let read_buf = 0x5300u64;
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
    let fd_statx_ino = |d: &mut SyscallDispatcher, m: &mut LinearMemory, fd: i64| -> u64 {
        assert_eq!(
            run(
                d,
                m,
                STATX,
                [fd as u64, 0x41c0, AT_EMPTY_PATH, STATX_INO, statx_buf, 0]
            ),
            0
        );
        let bytes = m
            .read_bytes(statx_buf, core::mem::size_of::<carrick_abi::LinuxStatx>())
            .unwrap();
        <carrick_abi::LinuxStatx as zerocopy::FromBytes>::read_from_bytes(&bytes)
            .unwrap()
            .stx_ino
    };
    let reopen_proc_fd =
        |d: &mut SyscallDispatcher, m: &mut LinearMemory, fd: i64, flags: u64| -> i64 {
            let p = format!("/proc/self/fd/{fd}\0");
            m.write_bytes(proc_path_buf, p.as_bytes()).unwrap();
            run(d, m, OPENAT, [fdcwd, proc_path_buf, flags, 0, 0, 0])
        };
    let read_fd = |d: &mut SyscallDispatcher, m: &mut LinearMemory, fd: i64| -> Vec<u8> {
        let n = run(d, m, READ, [fd as u64, read_buf, 128, 0, 0, 0]);
        assert!(n >= 0, "read({fd}) failed: {n}");
        m.read_bytes(read_buf, n as usize).unwrap()
    };

    // --- Case 1: copied-up lower file, held fd across unlink, reopen /proc/self/fd/N ---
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
        [fdcwd, 0x4040, LINUX_O_RDONLY, 0, 0, 0],
    );
    assert!(fd1 >= 0, "open /etc/unlink_moved failed: {fd1}");
    assert_eq!(fd_fstat_ino(&mut dispatcher, &mut memory, fd1), lower_ino_1);
    assert_eq!(fd_statx_ino(&mut dispatcher, &mut memory, fd1), lower_ino_1);

    // Unlink the copied-up upper file (drops origin mapping).
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            UNLINKAT,
            [fdcwd, 0x4040, 0, 0, 0, 0]
        ),
        0
    );

    // Reopen through /proc/self/fd/<fd1>: must keep the original object and lower_ino_1.
    let reopened1 = reopen_proc_fd(&mut dispatcher, &mut memory, fd1, LINUX_O_RDONLY);
    assert!(reopened1 >= 0, "reopen after unlink failed: {reopened1}");
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, reopened1),
        lower_ino_1,
        "fstat on /proc/self/fd reopen after unlink must match held fd's pinned guest inode"
    );
    assert_eq!(
        fd_statx_ino(&mut dispatcher, &mut memory, reopened1),
        lower_ino_1,
        "statx(AT_EMPTY_PATH) on /proc/self/fd reopen after unlink must match held fd's pinned guest inode"
    );
    assert_eq!(
        read_fd(&mut dispatcher, &mut memory, reopened1),
        b"unlink-lower-body\n"
    );

    // Reopening the reopened fd must also keep the pinned guest inode and contents.
    let reopened1_twice = reopen_proc_fd(&mut dispatcher, &mut memory, reopened1, LINUX_O_RDONLY);
    assert!(reopened1_twice >= 0);
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, reopened1_twice),
        lower_ino_1
    );
    assert_eq!(
        fd_statx_ino(&mut dispatcher, &mut memory, reopened1_twice),
        lower_ino_1
    );
    assert_eq!(
        read_fd(&mut dispatcher, &mut memory, reopened1_twice),
        b"unlink-lower-body\n"
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [reopened1_twice as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [reopened1 as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [fd1 as u64, 0, 0, 0, 0, 0]
        ),
        0
    );

    // --- Case 2: copied-up lower file, held fd across rename-over, reopen /proc/self/fd/N ---
    let lower_ino_2 = path_ino(&mut dispatcher, &mut memory, 0x4080);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4080, fdcwd, 0x40c0, 0, 0]
        ),
        0
    );
    let fd2 = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [fdcwd, 0x40c0, LINUX_O_RDWR, 0, 0, 0],
    );
    assert!(fd2 >= 0, "open /etc/rename_moved failed: {fd2}");
    assert_eq!(fd_fstat_ino(&mut dispatcher, &mut memory, fd2), lower_ino_2);

    // Create replacement file with distinct content and rename it over /etc/rename_moved.
    let repl_fd = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [
            fdcwd,
            0x4100,
            LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC,
            0o644,
            0,
            0,
        ],
    );
    assert!(repl_fd >= 0);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            WRITE,
            [repl_fd as u64, 0x4200, 8, 0, 0, 0]
        ),
        8
    );
    let repl_ino = fd_fstat_ino(&mut dispatcher, &mut memory, repl_fd);
    assert_ne!(repl_ino, lower_ino_2);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [repl_fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4100, fdcwd, 0x40c0, 0, 0]
        ),
        0
    );

    // Reopen through /proc/self/fd/<fd2>: must open the ORIGINAL object, NOT replacement!
    let reopened2 = reopen_proc_fd(&mut dispatcher, &mut memory, fd2, LINUX_O_RDONLY);
    assert!(
        reopened2 >= 0,
        "reopen after rename-over failed: {reopened2}"
    );
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, reopened2),
        lower_ino_2,
        "fstat on /proc/self/fd reopen after rename-over must match held fd, not replacement"
    );
    assert_eq!(
        fd_statx_ino(&mut dispatcher, &mut memory, reopened2),
        lower_ino_2,
        "statx(AT_EMPTY_PATH) on /proc/self/fd reopen after rename-over must match held fd"
    );
    assert_eq!(
        read_fd(&mut dispatcher, &mut memory, reopened2),
        b"rename-lower-body\n",
        "read on /proc/self/fd reopen after rename-over must return original contents"
    );
    // Reopening a writable fd after rename-over and writing to it must not
    // touch the replacement file at /etc/rename_moved.
    let reopened2_rw = reopen_proc_fd(&mut dispatcher, &mut memory, fd2, LINUX_O_RDWR);
    assert!(
        reopened2_rw >= 0,
        "writable reopen of upper host file after rename-over failed: {reopened2_rw}"
    );
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, reopened2_rw),
        lower_ino_2
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            WRITE,
            [reopened2_rw as u64, 0x4240, 2, 0, 0, 0]
        ),
        2
    );
    let repl_check_fd = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [fdcwd, 0x40c0, LINUX_O_RDONLY, 0, 0, 0],
    );
    assert!(repl_check_fd >= 0);
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, repl_check_fd),
        repl_ino
    );
    assert_eq!(
        read_fd(&mut dispatcher, &mut memory, repl_check_fd),
        b"rrrrrrrr",
        "writing to reopened fd must not overwrite replacement file by path"
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [repl_check_fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [reopened2_rw as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [reopened2 as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [fd2 as u64, 0, 0, 0, 0, 0]
        ),
        0
    );

    // --- Case 3: plain read-only lower file (never copied up), rename-over, reopen /proc/self/fd/N ---
    let lower_ino_3 = path_ino(&mut dispatcher, &mut memory, 0x4140);
    let fd3 = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [fdcwd, 0x4140, LINUX_O_RDONLY, 0, 0, 0],
    );
    assert!(fd3 >= 0);
    let repl3_fd = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [
            fdcwd,
            0x4180,
            LINUX_O_CREAT | LINUX_O_WRONLY | LINUX_O_TRUNC,
            0o644,
            0,
            0,
        ],
    );
    assert!(repl3_fd >= 0);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            WRITE,
            [repl3_fd as u64, 0x4200, 8, 0, 0, 0]
        ),
        8
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [repl3_fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            RENAMEAT,
            [fdcwd, 0x4180, fdcwd, 0x4140, 0, 0]
        ),
        0
    );

    let reopened3 = reopen_proc_fd(&mut dispatcher, &mut memory, fd3, LINUX_O_RDONLY);
    assert!(reopened3 >= 0);
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, reopened3),
        lower_ino_3
    );
    assert_eq!(
        fd_statx_ino(&mut dispatcher, &mut memory, reopened3),
        lower_ino_3
    );
    assert_eq!(
        read_fd(&mut dispatcher, &mut memory, reopened3),
        b"ro-lower-body\n"
    );
    // Writable reopen of an immutable lower fd must not mutate the lower layer.
    let rw_lower = reopen_proc_fd(&mut dispatcher, &mut memory, fd3, LINUX_O_RDWR);
    assert!(
        rw_lower < 0,
        "writable reopen of immutable lower fd must fail, got {rw_lower}"
    );
    assert_eq!(
        std::fs::read(lower.path().join("etc/ro_lower")).unwrap(),
        b"ro-lower-body\n"
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [reopened3 as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [fd3 as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
}

#[test]
fn proc_self_fd_reopen_still_linked_lower_file_writable_copies_up() {
    use carrick_abi::{LINUX_O_RDONLY, LINUX_O_RDWR};
    const OPENAT: u64 = 56;
    const CLOSE: u64 = 57;
    const READ: u64 = 63;
    const WRITE: u64 = 64;
    const NEWFSTATAT: u64 = 79;
    const FSTAT: u64 = 80;
    let fdcwd = LINUX_AT_FDCWD as u64;

    let lower = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(lower.path().join("etc")).unwrap();
    std::fs::write(lower.path().join("etc/still_linked"), b"00-lower-body").unwrap();

    let upper = tempfile::tempdir().unwrap();
    let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::with_rootfs(rootfs);
    dispatcher.set_fs_backend(Box::new(
        carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap(),
    ));

    let mut memory = LinearMemory::new(0x4000, vec![0; 0x3000]);
    memory.write_bytes(0x4000, b"/etc/still_linked\0").unwrap();
    memory.write_bytes(0x4040, b"XX").unwrap();
    let proc_path_buf = 0x4100u64;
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

    let lower_ino = path_ino(&mut dispatcher, &mut memory, 0x4000);
    let ro_fd = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [fdcwd, 0x4000, LINUX_O_RDONLY, 0, 0, 0],
    );
    assert!(ro_fd >= 0, "open lower file O_RDONLY failed: {ro_fd}");
    assert_eq!(fd_fstat_ino(&mut dispatcher, &mut memory, ro_fd), lower_ino);

    let proc_path = format!("/proc/self/fd/{ro_fd}\0");
    memory
        .write_bytes(proc_path_buf, proc_path.as_bytes())
        .unwrap();
    let rw_fd = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [fdcwd, proc_path_buf, LINUX_O_RDWR, 0, 0, 0],
    );
    assert!(
        rw_fd >= 0,
        "writable reopen of still-linked lower file must copy up, got {rw_fd}"
    );
    assert_eq!(fd_fstat_ino(&mut dispatcher, &mut memory, rw_fd), lower_ino);
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            WRITE,
            [rw_fd as u64, 0x4040, 2, 0, 0, 0]
        ),
        2
    );

    let check_fd = run(
        &mut dispatcher,
        &mut memory,
        OPENAT,
        [fdcwd, 0x4000, LINUX_O_RDONLY, 0, 0, 0],
    );
    assert!(check_fd >= 0);
    assert_eq!(
        fd_fstat_ino(&mut dispatcher, &mut memory, check_fd),
        lower_ino
    );
    let n = run(
        &mut dispatcher,
        &mut memory,
        READ,
        [check_fd as u64, read_buf, 64, 0, 0, 0],
    );
    assert!(n >= 0, "read after copy-up write failed: {n}");
    assert_eq!(
        memory.read_bytes(read_buf, n as usize).unwrap(),
        b"XX-lower-body",
        "path must see write made through writable /proc/self/fd reopen"
    );
    // The immutable lower layer file on disk must remain untouched.
    assert_eq!(
        std::fs::read(lower.path().join("etc/still_linked")).unwrap(),
        b"00-lower-body"
    );

    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [check_fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [rw_fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            CLOSE,
            [ro_fd as u64, 0, 0, 0, 0, 0]
        ),
        0
    );
}
