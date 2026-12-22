#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::dispatch::ThreadCtx;
use crate::dispatch::dispatcher::FsCrossSubsystem;
use std::sync::Arc;

#[test]
fn rename_open_descriptions_visits_only_matching_recorded_paths() {
    let dispatcher = SyscallDispatcher::new();
    for i in 0..256 {
        let outcome = dispatcher.install_fd(
            OpenDescription::SyntheticFile {
                base: OpenDescriptionBase::new(LINUX_O_RDONLY),
                path: format!("/unrelated/file{i}"),
                contents: Vec::new(),
                offset: 0,
                origin: carrick_vfs::SyntheticOrigin::Blob,
            },
            0,
        );
        assert!(matches!(outcome, DispatchOutcome::Returned { .. }));
    }
    let target = dispatcher.install_fd(
        OpenDescription::File {
            base: OpenDescriptionBase::new(LINUX_O_RDONLY),
            path: "/old/file".to_owned(),
            metadata: RootFsMetadata {
                path: "/old/file".into(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 0,
            },
            contents: FileContents::dense(Vec::new()),
            offset: 0,
            writable: false,
        },
        0,
    );
    let DispatchOutcome::Returned { value: fd } = target else {
        panic!("install target file: {target:?}");
    };
    dispatcher.record_fd_open_path(fd as i32, "/old/file".to_owned());

    let visited = dispatcher.rename_open_paths("/old", "/new");
    assert!(
        visited <= 1,
        "rename visited {visited} unrelated descriptions"
    );
    let open = dispatcher.open_file(fd as i32).unwrap();
    let description = crate::kernel::FileDescription::read_for_io(&open.description).unwrap();
    assert!(matches!(
        &*description,
        OpenDescription::File { path, .. } if path == "/new/file"
    ));
}

#[test]
fn rename_updates_description_when_recorded_fd_path_is_an_alias() {
    let dispatcher = SyscallDispatcher::new();
    let target = dispatcher.install_fd(
        OpenDescription::File {
            base: OpenDescriptionBase::new(LINUX_O_RDONLY),
            path: "/real/file".to_owned(),
            metadata: RootFsMetadata {
                path: "/real/file".into(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 0,
            },
            contents: FileContents::dense(Vec::new()),
            offset: 0,
            writable: false,
        },
        0,
    );
    let DispatchOutcome::Returned { value: fd } = target else {
        panic!("install target file: {target:?}");
    };
    dispatcher.record_fd_open_path(fd as i32, "/alias/file".to_owned());

    dispatcher.rename_open_paths("/real/file", "/real/renamed");
    let open = dispatcher.open_file(fd as i32).unwrap();
    let description = crate::kernel::FileDescription::read_for_io(&open.description).unwrap();
    assert!(matches!(
        &*description,
        OpenDescription::File { path, .. } if path == "/real/renamed"
    ));
    assert_eq!(
        dispatcher
            .lookup_recorded_fd_open_path(fd as i32)
            .as_deref(),
        Some("/alias/file")
    );
    drop(description);
    dispatcher.rename_open_paths("/real/renamed", "/real/again");
    let description = crate::kernel::FileDescription::read_for_io(&open.description).unwrap();
    assert!(matches!(
        &*description,
        OpenDescription::File { path, .. } if path == "/real/again"
    ));
}

/// Exercise the production lease grant with an actual identity-page mapping.
/// An alias write must advance the same Linux open-file-description offset.
#[cfg(feature = "syscall-shim")]
#[test]
fn seek_lease_regrant_after_dup_preserves_shared_offset() {
    use std::os::fd::IntoRawFd;

    for duplication in [23, 24, 25] {
        let mut dispatcher = SyscallDispatcher::new();
        let fd = dispatcher
            .install_fd_at_or_above(
                3,
                OpenFile::from_open_description_with_status_flags(
                    Arc::new(RwLock::new(OpenDescription::HostFile {
                        host_fd: HostFdRef::new(tempfile::tempfile().unwrap().into_raw_fd()),
                        metadata: RootFsMetadata {
                            path: "/lease-alias".into(),
                            kind: RootFsEntryKind::File,
                            mode: 0o600,
                            size: 0,
                        },
                        base: OpenDescriptionBase::new(LINUX_O_RDWR),
                        writable: true,
                    })),
                    LINUX_O_RDWR,
                    0,
                ),
            )
            .unwrap();
        let base = crate::memory::LINUX_IDENTITY_PAGE_BASE;
        let mut memory = LinearMemory::new(base, vec![0; 4096]);
        memory.write_bytes_raw(base + 256, b"x").unwrap();
        let context = dispatcher.capture_one_task_context().unwrap();
        let mut call = |number, args, memory: &mut LinearMemory| {
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(number, SyscallArgs::from(args)),
                    memory,
                    &CompatReporter::default(),
                )
                .unwrap()
        };
        assert_eq!(
            call(62, [fd as u64, 0, 0, 0, 0, 0], &mut memory),
            DispatchOutcome::Returned { value: 0 }
        );
        let duplicate_args = if duplication == 24 {
            [fd as u64, 99, 0, 0, 0, 0]
        } else {
            [fd as u64, 0, 0, 0, 0, 0]
        };
        let DispatchOutcome::Returned { value: alias } =
            call(duplication, duplicate_args, &mut memory)
        else {
            panic!("dup failed")
        };
        assert_eq!(
            call(62, [fd as u64, 0, 0, 0, 0, 0], &mut memory),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            call(64, [alias as u64, base + 256, 1, 0, 0, 0], &mut memory),
            DispatchOutcome::Returned { value: 1 }
        );
        assert_eq!(
            call(62, [fd as u64, 0, 1, 0, 0, 0], &mut memory),
            DispatchOutcome::Returned { value: 1 },
            "alias write must advance the leased descriptor's offset (duplication syscall {duplication})"
        );
    }
}

#[test]
fn host_file_lseek_does_not_publish_description_mutation() {
    use std::os::fd::IntoRawFd;

    let mut dispatcher = SyscallDispatcher::new();
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::HostFile {
                    host_fd: HostFdRef::new(tempfile::tempfile().unwrap().into_raw_fd()),
                    metadata: RootFsMetadata {
                        path: "/lseek-revision".into(),
                        kind: RootFsEntryKind::File,
                        mode: 0o600,
                        size: 0,
                    },
                    base: OpenDescriptionBase::new(LINUX_O_RDWR),
                    writable: true,
                })),
                LINUX_O_RDWR,
                0,
            ),
        )
        .unwrap();
    let open_file = dispatcher.open_file(fd).unwrap();
    let before = open_file.description.revision_for_test();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 64]);
    let result = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                62,
                SyscallArgs::from([fd as u64, 0, LINUX_SEEK_SET as u64, 0, 0, 0]),
            ),
            &mut memory,
            &CompatReporter::default(),
        )
        .unwrap();
    assert_eq!(result, DispatchOutcome::Returned { value: 0 });
    assert_eq!(
        open_file.description.revision_for_test(),
        before,
        "a host-owned offset change must not publish a Carrick description mutation"
    );
}

#[test]
fn host_file_write_does_not_publish_description_mutation() {
    use std::io::{Read, Seek};
    use std::os::fd::IntoRawFd;

    let host_file = tempfile::tempfile().unwrap();
    let verify = host_file.try_clone().unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::HostFile {
                    host_fd: HostFdRef::new(host_file.into_raw_fd()),
                    metadata: RootFsMetadata {
                        path: "/write-revision".into(),
                        kind: RootFsEntryKind::File,
                        mode: 0o600,
                        size: 0,
                    },
                    base: OpenDescriptionBase::new(LINUX_O_RDWR),
                    writable: true,
                })),
                LINUX_O_RDWR,
                0,
            ),
        )
        .unwrap();
    let open_file = dispatcher.open_file(fd).unwrap();
    let before_lease = open_file.description.revision_for_test();
    let lease = open_file.description.retain_fd_lease().unwrap();
    drop(lease);
    let after_lease = open_file.description.revision_for_test();
    let lease_publications = after_lease - before_lease;
    assert_eq!(lease_publications, 2, "retain and release publish fd_refs");
    let before = after_lease;
    let context = dispatcher.capture_one_task_context().unwrap();
    let expected = [0x5au8; 64];
    let mut memory = LinearMemory::new(0x4000, expected.to_vec());
    let result = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                64,
                SyscallArgs::from([fd as u64, 0x4000, expected.len() as u64, 0, 0, 0]),
            ),
            &mut memory,
            &CompatReporter::default(),
        )
        .unwrap();
    assert_eq!(result, DispatchOutcome::Returned { value: 64 });
    assert_eq!(
        open_file.description.revision_for_test() - before,
        lease_publications,
        "host write may publish its fd-lease lifecycle, but no Carrick description mutation"
    );
    let mut verify = verify;
    verify.rewind().unwrap();
    let mut actual = [0u8; 64];
    verify.read_exact(&mut actual).unwrap();
    assert_eq!(actual, expected);

    // Refill the inode cache between writes. Caching immutable identity must
    // never turn invalidation into a once-per-open operation.
    use std::os::fd::AsRawFd;
    for iteration in 1..=4 {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        assert_eq!(
            unsafe { libc::fstat(verify.as_raw_fd(), stat.as_mut_ptr()) },
            0
        );
        let stat = unsafe { stat.assume_init() };
        let record = dispatcher
            .fs
            .rootfs_vfs
            .get_or_fill_host_inode(verify.as_raw_fd(), &stat);
        assert_eq!(record.size, iteration * 64);
        if iteration == 4 {
            break;
        }
        let result = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(64, SyscallArgs::from([fd as u64, 0x4000, 64, 0, 0, 0])),
                &mut memory,
                &CompatReporter::default(),
            )
            .unwrap();
        assert_eq!(result, DispatchOutcome::Returned { value: 64 });
    }
}

#[test]
fn host_flush_injection_is_the_real_dispatch_operation() {
    use std::os::fd::{AsRawFd, BorrowedFd, IntoRawFd};
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct FailingHostIo(AtomicUsize);
    impl crate::dispatch::HostIo for FailingHostIo {
        fn sync(&self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        fn flush(&self, fd: BorrowedFd<'_>) -> Result<(), LinuxErrno> {
            assert!(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } >= 0);
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(carrick_abi::LINUX_EIO)
        }
    }
    let host_io = Arc::new(FailingHostIo(AtomicUsize::new(0)));
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_host_io(host_io.clone());
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::HostFile {
                    host_fd: HostFdRef::new(tempfile::tempfile().unwrap().into_raw_fd()),
                    metadata: RootFsMetadata {
                        path: "/injected-flush".into(),
                        kind: RootFsEntryKind::File,
                        mode: 0o600,
                        size: 0,
                    },
                    base: OpenDescriptionBase::new(LINUX_O_RDWR),
                    writable: true,
                })),
                LINUX_O_RDWR,
                0,
            ),
        )
        .unwrap();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 64]);
    for number in [82, 83, 267] {
        let result = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(number, SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0])),
                &mut memory,
                &CompatReporter::default(),
            )
            .unwrap();
        assert_eq!(result, DispatchOutcome::errno(carrick_abi::LINUX_EIO));
    }
    for number in [81, 84] {
        let result = dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(number, SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0])),
                &mut memory,
                &CompatReporter::default(),
            )
            .unwrap();
        assert_eq!(result, DispatchOutcome::Returned { value: 0 });
    }
    assert_eq!(host_io.0.load(Ordering::SeqCst), 5);
}

/// Closing the guest fd during a host wait must not invalidate its retained
/// flush target (or allow descriptor reuse to redirect the operation).
#[test]
fn flush_target_survives_guest_close() {
    use std::os::fd::IntoRawFd;
    let file = tempfile::tempfile().unwrap();
    let host_fd = file.into_raw_fd();
    let mut dispatcher = SyscallDispatcher::new();
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::HostFile {
                    host_fd: HostFdRef::new(host_fd),
                    metadata: RootFsMetadata {
                        path: std::path::PathBuf::from("/flush-target"),
                        kind: RootFsEntryKind::File,
                        mode: 0o600,
                        size: 0,
                    },
                    base: OpenDescriptionBase::new(LINUX_O_RDWR),
                    writable: true,
                })),
                LINUX_O_RDWR,
                0,
            ),
        )
        .unwrap();
    let target = dispatcher.host_file_fd_for_flush(fd).unwrap().unwrap();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 64]);
    let closed = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(57, SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0])),
            &mut memory,
            &CompatReporter::default(),
        )
        .unwrap();
    assert!(matches!(closed, DispatchOutcome::Returned { value: 0 }));
    assert_eq!(
        flush_host_fd(target),
        Ok(()),
        "the in-flight target owns the host fd"
    );
}

#[test]
fn procmap_query_reports_exact_next_filter_and_name_contracts() {
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_executable_path("/opt/ltp/testcases/bin/ioctl10");
    dispatcher.set_address_space_regions(vec![
        carrick_vfs::ProcMapsEntry {
            start: 0x10_000,
            end: 0x11_000,
            read: true,
            write: true,
            execute: false,
            sharing: carrick_vfs::ProcMapSharing::Private,
            path: String::new(),
        },
        carrick_vfs::ProcMapsEntry {
            start: 0x20_000,
            end: 0x22_000,
            read: true,
            write: false,
            execute: true,
            sharing: carrick_vfs::ProcMapSharing::Private,
            path: "/opt/ltp/testcases/bin/ioctl10".to_owned(),
        },
    ]);
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::SyntheticFile {
                    base: OpenDescriptionBase::new(LINUX_O_RDONLY),
                    path: "/proc/self/maps".to_owned(),
                    contents: Vec::new(),
                    offset: 0,
                    origin: carrick_vfs::SyntheticOrigin::Blob,
                })),
                LINUX_O_RDONLY,
                0,
            ),
        )
        .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let reporter = CompatReporter::default();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut query = carrick_abi::LinuxProcmapQuery {
        size: core::mem::size_of::<carrick_abi::LinuxProcmapQuery>() as u64,
        query_addr: 0x10_000,
        ..Default::default()
    };
    write_kernel_struct_raw(&mut memory, 0x4000, &query).unwrap();
    let run = |dispatcher: &mut SyscallDispatcher,
               memory: &mut LinearMemory,
               context: &crate::kernel::KernelContext| {
        dispatcher
            .dispatch(
                context,
                SyscallRequest::new(
                    29,
                    SyscallArgs::from([
                        fd as u64,
                        carrick_abi::LINUX_PROCMAP_QUERY,
                        0x4000,
                        0,
                        0,
                        0,
                    ]),
                ),
                memory,
                &reporter,
            )
            .unwrap()
    };

    assert_eq!(
        run(&mut dispatcher, &mut memory, &context),
        DispatchOutcome::Returned { value: 0 }
    );
    query = memory.read_struct(0x4000).unwrap();
    let vma_start = query.vma_start;
    let vma_end = query.vma_end;
    let vma_flags = query.vma_flags;
    let vma_page_size = query.vma_page_size;
    assert_eq!((vma_start, vma_end), (0x10_000, 0x11_000));
    assert_eq!(
        vma_flags,
        carrick_abi::LINUX_PROCMAP_QUERY_VMA_READABLE
            | carrick_abi::LINUX_PROCMAP_QUERY_VMA_WRITABLE
    );
    assert_eq!(vma_page_size, carrick_abi::LINUX_PAGE_SIZE);

    query = carrick_abi::LinuxProcmapQuery {
        size: core::mem::size_of::<carrick_abi::LinuxProcmapQuery>() as u64,
        query_addr: 0x0f_fff,
        ..Default::default()
    };
    write_kernel_struct_raw(&mut memory, 0x4000, &query).unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, &context),
        DispatchOutcome::errno(LINUX_ENOENT)
    );
    query.query_flags = carrick_abi::LINUX_PROCMAP_QUERY_COVERING_OR_NEXT_VMA;
    write_kernel_struct_raw(&mut memory, 0x4000, &query).unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, &context),
        DispatchOutcome::Returned { value: 0 }
    );

    query = carrick_abi::LinuxProcmapQuery {
        size: core::mem::size_of::<carrick_abi::LinuxProcmapQuery>() as u64,
        query_addr: 0x20_000,
        query_flags: carrick_abi::LINUX_PROCMAP_QUERY_VMA_WRITABLE,
        ..Default::default()
    };
    write_kernel_struct_raw(&mut memory, 0x4000, &query).unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, &context),
        DispatchOutcome::errno(LINUX_ENOENT)
    );

    query.query_flags = 0;
    query.vma_name_addr = 0x4100;
    query.vma_name_size = 256;
    write_kernel_struct_raw(&mut memory, 0x4000, &query).unwrap();
    assert_eq!(
        run(&mut dispatcher, &mut memory, &context),
        DispatchOutcome::Returned { value: 0 }
    );
    query = memory.read_struct(0x4000).unwrap();
    let vma_name_size = query.vma_name_size;
    let expected = b"/opt/ltp/testcases/bin/ioctl10\0";
    assert_eq!(vma_name_size as usize, expected.len());
    assert_eq!(memory.read_bytes(0x4100, expected.len()).unwrap(), expected);
}

#[test]
fn acquire_exec_source_overlong_path_returns_enametoolong_before_enoent() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let context = dispatcher.capture_one_task_context().unwrap();

    let overlong_component = format!("/tmp/{}", "a".repeat(256));
    let err = dispatcher
        .acquire_exec_source(&context, &overlong_component)
        .unwrap_err();
    assert!(
        matches!(
            err,
            crate::dispatch::executable_authority::ExecSourceError::Linux(
                crate::linux_abi::LINUX_ENAMETOOLONG
            )
        ),
        "expected ENAMETOOLONG, got {err:?}"
    );

    let overlong_path = format!("/{}", "a/".repeat(2048));
    assert!(overlong_path.len() >= 4096);
    let err = dispatcher
        .acquire_exec_source(&context, &overlong_path)
        .unwrap_err();
    assert!(
        matches!(
            err,
            crate::dispatch::executable_authority::ExecSourceError::Linux(
                crate::linux_abi::LINUX_ENAMETOOLONG
            )
        ),
        "expected ENAMETOOLONG, got {err:?}"
    );
}

#[test]
fn deep_cwd_allows_legal_relative_resolution_and_chdir_beyond_path_max() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();

    // Create a deep directory hierarchy whose total path exceeds 4000 bytes.
    // 20 components of 200 bytes each -> 4020 bytes.
    let comp = "a".repeat(200);
    let mut deep_cwd = String::new();
    for _ in 0..20 {
        deep_cwd.push('/');
        deep_cwd.push_str(&comp);
        backend.make_dir(&deep_cwd).unwrap();
    }
    assert_eq!(deep_cwd.len(), 4020);

    // Create a child directory under deep_cwd:
    let next_dir_name = "b".repeat(100);
    let child_dir = format!("{deep_cwd}/{next_dir_name}");
    backend.make_dir(&child_dir).unwrap();
    assert_eq!(child_dir.len(), 4121);
    assert!(child_dir.len() >= 4096);

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let context = dispatcher.capture_one_task_context().unwrap();
    // Set cwd to deep_cwd.
    context.resources().fs_context().set_cwd(deep_cwd.clone());
    dispatcher.try_set_cwd(&deep_cwd).unwrap();
    assert_eq!(dispatcher.cwd(), deep_cwd);

    // 1. Caller in already-deep cwd can resolve a legal relative component when
    // semantic absolute result exceeds 4096 bytes.
    let resolved = dispatcher
        .resolve_at_path(LINUX_AT_FDCWD, &next_dir_name)
        .unwrap();
    assert_eq!(resolved, child_dir);

    let canon = dispatcher.canonicalize_following(&resolved).unwrap();
    assert_eq!(canon, child_dir);

    let md = dispatcher.layered_metadata(&canon).unwrap();
    assert_eq!(md.kind, RootFsEntryKind::Directory);

    // 2. Caller in already-deep cwd can chdir to a legal relative component when
    // semantic absolute result exceeds 4096 bytes.
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory
        .write_bytes(0x4000, format!("{next_dir_name}\0").as_bytes())
        .unwrap();
    let outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::CHDIR.raw(),
                SyscallArgs::from([0x4000, 0, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(outcome, DispatchOutcome::Returned { value: 0 });
    assert_eq!(dispatcher.cwd(), child_dir);

    // 3. Individual components over 255 still return ENAMETOOLONG:
    let overlong_comp = "c".repeat(256);
    let err = dispatcher
        .resolve_at_path(LINUX_AT_FDCWD, &overlong_comp)
        .unwrap_err();
    assert_eq!(err, crate::linux_abi::LINUX_ENAMETOOLONG);

    memory
        .write_bytes(0x4000, format!("{overlong_comp}\0").as_bytes())
        .unwrap();
    let outcome = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                carrick_abi::syscall::nr::CHDIR.raw(),
                SyscallArgs::from([0x4000, 0, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(
        outcome,
        DispatchOutcome::errno(crate::linux_abi::LINUX_ENAMETOOLONG)
    );

    // 4. A guest-supplied pathname of 4096 bytes or more still returns ENAMETOOLONG:
    let overlong_rel = "a/".repeat(2048);
    assert!(overlong_rel.len() >= 4096);
    let err = dispatcher
        .resolve_at_path(LINUX_AT_FDCWD, &overlong_rel)
        .unwrap_err();
    assert_eq!(err, crate::linux_abi::LINUX_ENAMETOOLONG);

    let overlong_abs = format!("/{}", "a/".repeat(2048));
    assert!(overlong_abs.len() >= 4096);
    let err = dispatcher
        .resolve_at_path(LINUX_AT_FDCWD, &overlong_abs)
        .unwrap_err();
    assert_eq!(err, crate::linux_abi::LINUX_ENAMETOOLONG);
}

#[test]
fn proc_exe_open_fd_tracks_dentry_and_reads_retained_live_object() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend
        .set_file_contents("/image", b"old-image".to_vec())
        .unwrap();
    backend.set_mode("/image", 0o755).unwrap();
    backend
        .set_file_contents("/other", b"other".to_vec())
        .unwrap();
    backend.set_mode("/other", 0o755).unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend.clone()));
    let context = dispatcher.capture_one_task_context().unwrap();
    let source = dispatcher.acquire_exec_source(&context, "/image").unwrap();
    dispatcher.set_executable_identity_with_source(
        "/image",
        vec!["image".into()],
        Vec::new(),
        source,
    );

    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x2000]);
    memory.write_bytes(0x4000, b"/proc/self/exe\0").unwrap();
    let fd = match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                56,
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_O_RDONLY, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        other => panic!("open /proc/self/exe failed: {other:?}"),
    };

    let fd_link = format!("/proc/self/fd/{fd}\0");
    memory.write_bytes(0x4100, fd_link.as_bytes()).unwrap();
    let readlink = |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory| {
        let outcome = dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    78,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4100, 0x4200, 128, 0, 0]),
                ),
                memory,
                &reporter,
            )
            .unwrap();
        let DispatchOutcome::Returned { value } = outcome else {
            panic!("readlink failed: {outcome:?}");
        };
        memory.read_bytes(0x4200, value as usize).unwrap()
    };
    assert_eq!(readlink(&mut dispatcher, &mut memory), b"/image");

    memory.write_bytes(0x4300, b"/image\0").unwrap();
    memory.write_bytes(0x4400, b"/renamed\0").unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    38,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4300, LINUX_AT_FDCWD, 0x4400, 0, 0])
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(readlink(&mut dispatcher, &mut memory), b"/renamed");

    let other = dispatcher.acquire_exec_source(&context, "/other").unwrap();
    dispatcher.set_executable_identity_with_source(
        "/other",
        vec!["other".into()],
        Vec::new(),
        other,
    );
    let writer = match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                56,
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4400, LINUX_O_WRONLY, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        other => panic!("open renamed executable for mutation failed: {other:?}"),
    };
    memory.write_bytes(0x4600, b"updated-image").unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(64, SyscallArgs::from([writer as u64, 0x4600, 13, 0, 0, 0]),),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 13 }
    );
    let read = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(63, SyscallArgs::from([fd as u64, 0x4500, 64, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(read, DispatchOutcome::Returned { value: 13 });
    assert_eq!(memory.read_bytes(0x4500, 13).unwrap(), b"updated-image");

    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(35, SyscallArgs::from([LINUX_AT_FDCWD, 0x4400, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        readlink(&mut dispatcher, &mut memory),
        b"/renamed (deleted)"
    );
}

fn two_namespaced_roots_for_async_owner() -> (
    Arc<crate::kernel::Kernel>,
    crate::kernel::KernelContext,
    crate::kernel::KernelContext,
) {
    use carrick_kernel_arena::arena::KernelArena;

    use crate::kernel::{Container, LaunchContext, RootBootstrap, RunId};
    use crate::namespace::pid::NsSharedRegion;

    let arena = Box::leak(Box::new(KernelArena::create().expect("test kernel arena")));
    let alpha = Arc::new(Container::new(LaunchContext::unmanaged(RunId::new(
        "fasync-alpha",
    ))));
    alpha
        .install_pid_ns(NsSharedRegion::allocate(arena).expect("alpha pid namespace"))
        .expect("install alpha pid namespace");
    let alpha_bootstrap = RootBootstrap::for_reference_model(
        4_710,
        carrick_hal::ThreadId::synthetic_for_tests(4_710),
        "fasync-alpha-init".to_owned(),
    )
    .expect("alpha bootstrap")
    .with_container(alpha);
    let (kernel, alpha) =
        crate::kernel::Kernel::bootstrap_root(alpha_bootstrap).expect("publish alpha root");

    let beta = Arc::new(Container::new(LaunchContext::unmanaged(RunId::new(
        "fasync-beta",
    ))));
    beta.install_pid_ns(NsSharedRegion::allocate(arena).expect("beta pid namespace"))
        .expect("install beta pid namespace");
    let beta = kernel
        .prepare_container_root(
            carrick_hal::ThreadId::synthetic_for_tests(4_720),
            None,
            "fasync-beta-init".to_owned(),
            beta,
            None,
        )
        .expect("prepare beta root")
        .commit()
        .expect("publish beta root");
    (kernel, alpha, beta)
}

#[test]
fn async_process_owner_is_bound_to_the_exact_container_generation() {
    let (_kernel, alpha, beta) = two_namespaced_roots_for_async_owner();
    let alpha_owner =
        crate::kernel::objects::CapturedAsyncIoOwner::capture(&alpha, LINUX_F_OWNER_PID, 1);
    let beta_owner =
        crate::kernel::objects::CapturedAsyncIoOwner::capture(&beta, LINUX_F_OWNER_PID, 1);
    assert_eq!(alpha_owner.visible.owner_pid, 1);
    assert_eq!(beta_owner.visible.owner_pid, 1);
    let signal =
        crate::kernel::LinuxSignal::for_signal_number(LINUX_SIGIO).expect("valid async signal");
    let info = carrick_abi::LinuxSiginfo::sigpoll(LINUX_SIGIO, carrick_abi::LINUX_POLL_MSG, 0, 7);

    assert!(alpha_owner.post_kernel_signal(alpha.kernel(), signal, Some(info)));
    assert!(
        alpha
            .shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO)
    );
    assert!(
        !beta
            .shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO),
        "the other container's visible PID 1 must not receive alpha's event",
    );

    assert!(beta_owner.post_kernel_signal(beta.kernel(), signal, Some(info)));
    assert!(
        beta.shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO)
    );
}

#[test]
fn async_thread_owner_is_bound_to_the_exact_container_generation() {
    let (_kernel, alpha, beta) = two_namespaced_roots_for_async_owner();
    let alpha_owner =
        crate::kernel::objects::CapturedAsyncIoOwner::capture(&alpha, LINUX_F_OWNER_TID, 1);
    let signal =
        crate::kernel::LinuxSignal::for_signal_number(LINUX_SIGIO).expect("valid async signal");

    assert!(alpha_owner.post_kernel_signal(alpha.kernel(), signal, None));
    assert!(
        alpha
            .thread()
            .signal_state()
            .pending()
            .contains(LINUX_SIGIO)
    );
    assert!(
        !beta.thread().signal_state().pending().contains(LINUX_SIGIO),
        "the other container's visible TID 1 must not receive alpha's event",
    );
    assert!(
        !alpha
            .shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO),
        "F_OWNER_TID must not degrade to process-directed delivery",
    );
}

#[test]
fn async_owner_never_follows_a_reused_internal_pid() {
    let (kernel, alpha, _beta) = two_namespaced_roots_for_async_owner();
    let root_binding = alpha.task_binding();
    let root_tid = alpha.thread().key().tid;
    let plan = crate::kernel::ClonePlan::from_flags(carrick_abi::LinuxCloneFlags::empty())
        .expect("fork plan");
    let child_a = kernel
        .reserve_fork(&alpha, plan, "fasync-child-a".to_owned(), None)
        .expect("reserve child A")
        .prepare_reference(carrick_hal::ThreadId::synthetic_for_tests(4_731))
        .expect("prepare child A")
        .commit()
        .expect("publish child A")
        .into_parts()
        .expect("start child A")
        .0;
    let child_a_key = child_a.task().key();
    let owner = crate::kernel::objects::CapturedAsyncIoOwner::capture(&alpha, LINUX_F_OWNER_PID, 2);

    kernel
        .exit_task_key_eventually(
            child_a_key,
            crate::kernel::LinuxWaitStatus::from_wait_encoding(0),
        )
        .expect("exit child A");
    drop(child_a);
    assert!(matches!(
        kernel.wait_child(
            alpha.task().key().id,
            Some(child_a_key.id),
            crate::kernel::WaitMode::Consume,
        ),
        Ok(crate::kernel::WaitOutcome::Exited(_))
    ));
    kernel.sweep_retired_threads();
    kernel.ids().set_next_for_tests(child_a_key.id.raw());

    let alpha = root_binding.capture(root_tid).expect("fresh root context");
    let child_b = kernel
        .reserve_fork(&alpha, plan, "fasync-child-b".to_owned(), None)
        .expect("reserve child B")
        .prepare_reference(carrick_hal::ThreadId::synthetic_for_tests(4_732))
        .expect("prepare child B")
        .commit()
        .expect("publish child B")
        .into_parts()
        .expect("start child B")
        .0;
    assert_eq!(child_b.task().key().id, child_a_key.id);
    assert_ne!(child_b.task().key(), child_a_key);

    let signal =
        crate::kernel::LinuxSignal::for_signal_number(LINUX_SIGIO).expect("valid async signal");
    assert!(!owner.post_kernel_signal(&kernel, signal, None));
    assert!(
        !child_b
            .shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO),
        "a late readiness event must not follow the recycled PID",
    );
}

#[test]
fn async_process_group_owner_is_bound_to_the_exact_container_generation() {
    let (_kernel, alpha, beta) = two_namespaced_roots_for_async_owner();
    let alpha_owner =
        crate::kernel::objects::CapturedAsyncIoOwner::capture(&alpha, LINUX_F_OWNER_PGRP, 1);
    let signal =
        crate::kernel::LinuxSignal::for_signal_number(LINUX_SIGIO).expect("valid async signal");

    assert!(alpha_owner.post_kernel_signal(alpha.kernel(), signal, None));
    assert!(
        alpha
            .shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO)
    );
    assert!(
        !beta
            .shared()
            .pending_signals()
            .present()
            .contains(LINUX_SIGIO),
        "the other container's visible PGID 1 must not receive alpha's event",
    );
}

#[test]
fn tiocspgrp_distinguishes_invalid_ids_from_absent_groups() {
    let (kernel, alpha, beta) = two_namespaced_roots_for_async_owner();

    assert_eq!(resolve_tiocspgrp(&alpha, -1), Err(LINUX_EINVAL));
    assert_eq!(resolve_tiocspgrp(&alpha, 0), Err(LINUX_EINVAL));
    assert_eq!(resolve_tiocspgrp(&alpha, 99), Err(LINUX_EPERM));
    assert_eq!(
        resolve_tiocspgrp(&alpha, 1),
        Ok(alpha.task().process_group())
    );
    assert_eq!(
        resolve_tiocspgrp(&beta, 1),
        Ok(beta.task().process_group()),
        "the same visible PGID resolves only in the caller's container",
    );

    let child = kernel
        .reserve_fork(
            &alpha,
            crate::kernel::ClonePlan::from_flags(LinuxCloneFlags::empty()).expect("fork plan"),
            "tiocspgrp-foreign-session".to_owned(),
            None,
        )
        .expect("reserve session leader")
        .prepare_reference(carrick_hal::ThreadId::synthetic_for_tests(4_733))
        .expect("prepare session leader")
        .commit()
        .expect("publish session leader")
        .into_parts()
        .expect("start session leader")
        .0;
    kernel
        .create_session(child.task().key().id, None)
        .expect("create foreign session");
    let visible_group =
        crate::namespace::pid::process_group_to_ns_for(&alpha, child.task().process_group())
            .expect("foreign session group remains visible in the container");
    assert_eq!(
        resolve_tiocspgrp(
            &alpha,
            i32::try_from(visible_group).expect("visible PGID fits i32"),
        ),
        Err(LINUX_EPERM),
        "a positive PGID outside the caller's session is a permission error",
    );
}

#[test]
fn foreign_numeric_proc_pid_never_aliases_the_callers_fd_table() {
    assert_eq!(proc_self_fd_number("/proc/4242/fd/7", Some(1)), None);
    assert_eq!(
        proc_self_fdinfo_number("/proc/4242/fdinfo/7", Some(1)),
        None
    );
    assert_eq!(proc_self_magic_link("/proc/4242/exe", Some(1)), None);

    assert_eq!(proc_self_fd_number("/proc/1/fd/7", Some(1)), Some(7));
    assert_eq!(
        proc_self_fdinfo_number("/proc/1/fdinfo/7", Some(1)),
        Some(7)
    );
    assert_eq!(proc_self_magic_link("/proc/1/exe", Some(1)), Some("exe"));
}

fn logical_lock_request(
    owner: (i32, u64),
    range: (u64, u64),
    write: bool,
) -> LogicalRecordLockRequest {
    LogicalRecordLockRequest {
        file: LeaseFileId::Path("/logical-lock".to_owned()),
        owner: LogicalRecordLockOwner::Process {
            pid: owner.0,
            serial: owner.1,
        },
        range: LogicalRecordLockRange {
            start: range.0,
            end: range.1,
        },
        write,
    }
}

#[test]
fn hvpatch_classic_record_locks_conflict_by_task_generation_and_release_on_close() {
    let locks = LogicalRecordLocks::default();
    let parent = logical_lock_request((41, 1), (0, 10), true);
    let child = logical_lock_request((42, 2), (0, 10), true);

    assert_eq!(locks.try_set(parent.clone()), Ok(()));
    assert_eq!(locks.try_set(child.clone()), Err(LINUX_EAGAIN));
    let conflict = locks.conflict(&child).expect("parent conflict");
    assert_eq!(conflict.owner, parent.owner);
    assert!(conflict.write);

    locks.release_file_owner(&parent.file, parent.owner);
    assert_eq!(locks.try_set(child), Ok(()));
}

#[test]
fn hvpatch_classic_record_lock_replacement_splits_only_the_callers_range() {
    let locks = LogicalRecordLocks::default();
    let whole = logical_lock_request((41, 1), (0, 30), true);
    assert_eq!(locks.try_set(whole.clone()), Ok(()));

    locks.unlock(
        &whole.file,
        whole.owner,
        LogicalRecordLockRange { start: 10, end: 20 },
    );
    let state = locks.state();
    assert_eq!(state.locks.len(), 2);
    assert_eq!(
        state.locks[0].range,
        LogicalRecordLockRange { start: 0, end: 10 }
    );
    assert_eq!(
        state.locks[1].range,
        LogicalRecordLockRange { start: 20, end: 30 }
    );
}

/// fcntl(2): "EDEADLK — It was detected that the specified F_SETLKW command
/// would cause a deadlock." LTP fcntl17 builds exactly this cycle with three
/// processes and reports `TFAIL: Alarm expired, deadlock not detected` when the
/// kernel never returns EDEADLK — carrick had no wait-for graph at all, so the
/// waiters simply parked forever and the suite TIMEOUTed.
#[test]
fn f_setlkw_cycle_reports_edeadlk_instead_of_parking_forever() {
    let locks = Arc::new(LogicalRecordLocks::default());
    let a = logical_lock_request((41, 1), (0, 10), true);
    let b = logical_lock_request((42, 1), (10, 20), true);
    assert_eq!(locks.try_set(a.clone()), Ok(()));
    assert_eq!(locks.try_set(b.clone()), Ok(()));

    // Owner A blocks waiting for B's range. Park it on a helper thread so the
    // wait-for edge is live while the main thread closes the cycle.
    let waiter = {
        let locks = Arc::clone(&locks);
        let a_wants_b = logical_lock_request((41, 1), (10, 20), true);
        std::thread::spawn(move || {
            locks.wait_set_interruptibly(
                &a_wants_b,
                crate::thread::ThreadId::synthetic_for_tests(1),
                carrick_abi::SigBlockMask::NONE,
                &carrick_hal::NullHostSignalBridge::default(),
            )
        })
    };
    // Wait for A's edge to appear rather than sleeping a fixed amount.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if locks.state().waits_on(a.owner).is_some() {
            break;
        }
        std::thread::yield_now();
    }
    assert!(
        locks.state().waits_on(a.owner).is_some(),
        "owner A should have published a wait-for edge"
    );

    // B now wants A's range: A waits on B, B would wait on A. That is a cycle.
    let b_wants_a = logical_lock_request((42, 1), (0, 10), true);
    assert_eq!(
        locks.wait_set_interruptibly(
            &b_wants_a,
            crate::thread::ThreadId::synthetic_for_tests(2),
            carrick_abi::SigBlockMask::NONE,
            &carrick_hal::NullHostSignalBridge::default(),
        ),
        Err(crate::linux_abi::LINUX_EDEADLK),
        "closing the cycle must be EDEADLK, not an unbounded park"
    );

    // Releasing B lets A through, proving the edge was retracted, not leaked.
    locks.unlock(&b.file, b.owner, b.range);
    assert_eq!(waiter.join().expect("waiter thread"), Ok(()));
    assert!(locks.state().waiting_on.is_empty());
}

/// The HVPatch reactor never parks a thread in `wait_set_interruptibly`: a
/// blocked `F_SETLKW` is re-polled through `LogicalRecordLockWait::try_acquire`
/// (`try_drive_blocking_record_lock`). That poll therefore has to be the thing
/// that publishes the waiter's wait-for edge and checks for a cycle, or the
/// graph stays empty for every real guest and LTP `fcntl17` reports
/// `Alarm expired, deadlock not detected` while all three processes sit parked.
#[test]
fn reactor_polled_f_setlkw_cycle_reports_edeadlk() {
    let locks = Arc::new(LogicalRecordLocks::default());
    let a = logical_lock_request((41, 1), (0, 10), true);
    let b = logical_lock_request((42, 1), (10, 20), true);
    assert_eq!(locks.try_set(a.clone()), Ok(()));
    assert_eq!(locks.try_set(b.clone()), Ok(()));

    // A wants B's range: polled, not acquired, and its edge is now live.
    let a_wants_b = LogicalRecordLockWait::new(
        Arc::clone(&locks),
        logical_lock_request((41, 1), (10, 20), true),
        crate::thread::ThreadId::synthetic_for_tests(1),
        carrick_abi::SigBlockMask::NONE,
    );
    assert_eq!(a_wants_b.try_acquire(), Err(LINUX_EAGAIN));
    assert!(
        locks.state().waits_on(a.owner).is_some(),
        "a polled F_SETLKW must publish its wait-for edge"
    );

    // B wants A's range: A waits on B, B would wait on A — a cycle. The poll
    // that would close it must report EDEADLK, and must NOT leave B's edge
    // behind (B is not blocked; it got an error).
    let b_wants_a = LogicalRecordLockWait::new(
        Arc::clone(&locks),
        logical_lock_request((42, 1), (0, 10), true),
        crate::thread::ThreadId::synthetic_for_tests(2),
        carrick_abi::SigBlockMask::NONE,
    );
    assert_eq!(
        b_wants_a.try_acquire(),
        Err(crate::linux_abi::LINUX_EDEADLK),
        "closing the cycle through the reactor poll must be EDEADLK"
    );
    assert!(locks.state().waits_on(b.owner).is_none());

    // The verdict is per-attempt: A is still legitimately blocked, so a
    // re-poll after B's request failed is still EAGAIN, never EDEADLK.
    assert_eq!(a_wants_b.try_acquire(), Err(LINUX_EAGAIN));

    // B gives up its lock instead: A's next poll acquires and retracts its edge.
    locks.unlock(&b.file, b.owner, b.range);
    assert_eq!(a_wants_b.try_acquire(), Ok(()));
    assert!(locks.state().waiting_on.is_empty());
}

/// The reactor can first poll a contended F_SETLKW after its blocker closes.
/// Granting the wait must publish occupancy before the new owner's close
/// checks the empty-table shortcut; a third process must then acquire.
#[test]
fn reactor_grant_then_close_releases_record_lock_for_third_owner() {
    let dispatcher = SyscallDispatcher::new();
    let locks = Arc::clone(&dispatcher.fs_view().fs.classic_record_locks);
    let blocker = logical_lock_request((41, 1), (0, 10), true);
    let owner = logical_lock_request((42, 2), (0, 10), true);
    let third = logical_lock_request((43, 3), (0, 10), true);
    let installed = dispatcher.install_fd(
        OpenDescription::File {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            path: "/logical-lock".to_owned(),
            metadata: RootFsMetadata {
                path: "/logical-lock".into(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 0,
            },
            contents: FileContents::dense(Vec::new()),
            offset: 0,
            writable: true,
        },
        0,
    );
    let DispatchOutcome::Returned { value: fd } = installed else {
        panic!("install lock owner fd: {installed:?}");
    };
    let open_file = dispatcher.open_file(fd as i32).expect("lock owner fd");
    assert_eq!(locks.try_set(blocker.clone()), Ok(()));
    assert_eq!(locks.try_set(owner.clone()), Err(LINUX_EAGAIN));
    let waiter = LogicalRecordLockWait::new(
        Arc::clone(&locks),
        owner.clone(),
        crate::thread::ThreadId::synthetic_for_tests(42),
        carrick_abi::SigBlockMask::NONE,
    );

    locks.release_file_owner(&blocker.file, blocker.owner);
    assert!(locks.is_empty());
    assert_eq!(waiter.try_acquire(), Ok(()));
    // Invoke the exact close(fd) owner-release hook while the continuation
    // still lives, not a test copy of its fast-path decision.
    dispatcher.fs_view().release_hvpatch_classic_record_locks(
        crate::kernel::TaskKey {
            id: carrick_personality_linux::identity::task_id_from_linux_pid(42)
                .expect("owner task id"),
            serial: crate::kernel::TaskSerial::from_raw_u64(2).expect("owner task serial"),
        },
        &open_file,
    );
    assert_eq!(locks.try_set(third), Ok(()));
}

/// A waiter that is abandoned without ever acquiring — the continuation is
/// torn down by EINTR, exit or exec — must retract its edge when the wait is
/// dropped, or the stale edge would convict a later, unrelated waiter of a
/// deadlock that no longer exists.
#[test]
fn dropped_reactor_record_lock_wait_retracts_its_edge() {
    let locks = Arc::new(LogicalRecordLocks::default());
    let a = logical_lock_request((41, 1), (0, 10), true);
    assert_eq!(locks.try_set(a.clone()), Ok(()));

    let b_wants_a = LogicalRecordLockWait::new(
        Arc::clone(&locks),
        logical_lock_request((42, 1), (0, 10), true),
        crate::thread::ThreadId::synthetic_for_tests(2),
        carrick_abi::SigBlockMask::NONE,
    );
    assert_eq!(b_wants_a.try_acquire(), Err(LINUX_EAGAIN));
    let clone = b_wants_a.clone();
    drop(b_wants_a);
    assert!(
        locks
            .state()
            .waits_on(LogicalRecordLockOwner::Process { pid: 42, serial: 1 })
            .is_some(),
        "a live clone of the wait keeps the edge published"
    );
    drop(clone);
    assert!(
        locks.state().waiting_on.is_empty(),
        "the last handle to an abandoned wait retracts its edge"
    );

    // With B gone, A asking for what B wanted is trivially not a deadlock.
    let a_again = LogicalRecordLockWait::new(
        Arc::clone(&locks),
        logical_lock_request((41, 1), (0, 10), true),
        crate::thread::ThreadId::synthetic_for_tests(1),
        carrick_abi::SigBlockMask::NONE,
    );
    assert_eq!(a_again.try_acquire(), Ok(()));
}

#[test]
fn hvpatch_blocking_classic_record_lock_wakes_after_unlock() {
    let locks = Arc::new(LogicalRecordLocks::default());
    let parent = logical_lock_request((41, 1), (0, 10), true);
    let child = logical_lock_request((42, 2), (0, 10), true);
    assert_eq!(locks.try_set(parent.clone()), Ok(()));

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker_locks = Arc::clone(&locks);
    let worker = std::thread::spawn(move || {
        started_tx.send(()).expect("publish waiter start");
        let result = worker_locks.wait_set_interruptibly(
            &child,
            crate::thread::ThreadId::synthetic_for_tests(42),
            carrick_abi::SigBlockMask::NONE,
            &carrick_hal::NullHostSignalBridge::default(),
        );
        done_tx.send(result).expect("publish waiter result");
    });
    started_rx.recv().expect("waiter started");
    assert!(
        done_rx
            .recv_timeout(std::time::Duration::from_millis(20))
            .is_err(),
        "conflicting F_SETLKW must remain parked"
    );

    locks.unlock(&parent.file, parent.owner, parent.range);
    assert_eq!(
        done_rx.recv_timeout(std::time::Duration::from_secs(1)),
        Ok(Ok(()))
    );
    worker.join().expect("logical record-lock waiter");
}

#[test]
fn blocking_record_lock_ignores_blocked_signal_but_unblocked_signal_is_eintr() {
    let locks = Arc::new(LogicalRecordLocks::default());
    let blocker = logical_lock_request((51, 1), (0, 10), true);
    let waiter = logical_lock_request((52, 2), (0, 10), true);
    assert_eq!(locks.try_set(blocker.clone()), Ok(()));
    let tid = crate::thread::ThreadId::synthetic_for_tests(42_851);
    let bridge = Arc::new(carrick_hal::NullHostSignalBridge::default());
    carrick_hal::HostSignalBridge::publish_pending_for(&*bridge, tid.raw(), 10);
    let blocked = carrick_abi::SigBlockMask::blocking_all_of(carrick_abi::SigSet::EMPTY.with(10));
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_locks = Arc::clone(&locks);
    let worker_bridge = Arc::clone(&bridge);
    let worker = std::thread::spawn(move || {
        let result = worker_locks.wait_set_interruptibly(&waiter, tid, blocked, &*worker_bridge);
        tx.send(result).expect("record wait result");
    });
    let premature = rx.recv_timeout(std::time::Duration::from_millis(30));
    locks.release_file_owner(&blocker.file, blocker.owner);
    let settled = rx.recv_timeout(std::time::Duration::from_secs(1));
    worker.join().expect("record waiter");
    let _ = carrick_hal::HostSignalBridge::take_pending_for(&*bridge, tid.raw());
    assert!(
        premature.is_err(),
        "blocked signal must leave F_SETLKW parked: {premature:?}"
    );
    assert_eq!(settled, Ok(Ok(())));

    let unblocked_tid = crate::thread::ThreadId::synthetic_for_tests(42_852);
    let unblocked_waiter = logical_lock_request((54, 4), (0, 10), true);
    assert_eq!(locks.try_set(unblocked_waiter.clone()), Err(LINUX_EAGAIN));
    carrick_hal::HostSignalBridge::publish_pending_for(&*bridge, unblocked_tid.raw(), 10);
    assert_eq!(
        locks.wait_set_interruptibly(
            &unblocked_waiter,
            unblocked_tid,
            carrick_abi::SigBlockMask::NONE,
            &*bridge,
        ),
        Err(LINUX_EINTR)
    );
    assert_eq!(LINUX_EINTR.get(), 4);
    let _ = carrick_hal::HostSignalBridge::take_pending_for(&*bridge, unblocked_tid.raw());
}

#[test]
fn blocking_flock_ignores_blocked_signal_but_unblocked_signal_is_eintr() {
    let locks = Arc::new(LogicalRecordLocks::default());
    let file = LeaseFileId::Path("/signal-flock".to_owned());
    assert_eq!(locks.try_flock(file.clone(), 1, true), Ok(()));
    let tid = crate::thread::ThreadId::synthetic_for_tests(42_853);
    let bridge = Arc::new(carrick_hal::NullHostSignalBridge::default());
    carrick_hal::HostSignalBridge::publish_pending_for(&*bridge, tid.raw(), 10);
    let blocked = carrick_abi::SigBlockMask::blocking_all_of(carrick_abi::SigSet::EMPTY.with(10));
    let (tx, rx) = std::sync::mpsc::channel();
    let worker_locks = Arc::clone(&locks);
    let worker_file = file.clone();
    let worker_bridge = Arc::clone(&bridge);
    let worker = std::thread::spawn(move || {
        let result = worker_locks.wait_flock_interruptibly(
            &worker_file,
            2,
            true,
            tid,
            blocked,
            &*worker_bridge,
        );
        tx.send(result).expect("flock wait result");
    });
    let premature = rx.recv_timeout(std::time::Duration::from_millis(30));
    locks.unlock_flock(&file, 1);
    let settled = rx.recv_timeout(std::time::Duration::from_secs(1));
    worker.join().expect("flock waiter");
    let _ = carrick_hal::HostSignalBridge::take_pending_for(&*bridge, tid.raw());
    assert!(
        premature.is_err(),
        "blocked signal must leave flock parked: {premature:?}"
    );
    assert_eq!(settled, Ok(Ok(())));

    assert_eq!(locks.try_flock(file.clone(), 3, true), Err(LINUX_EAGAIN));
    let unblocked_tid = crate::thread::ThreadId::synthetic_for_tests(42_854);
    carrick_hal::HostSignalBridge::publish_pending_for(&*bridge, unblocked_tid.raw(), 10);
    assert_eq!(
        locks.wait_flock_interruptibly(
            &file,
            3,
            true,
            unblocked_tid,
            carrick_abi::SigBlockMask::NONE,
            &*bridge,
        ),
        Err(LINUX_EINTR)
    );
    assert_eq!(LINUX_EINTR.get(), 4);
    let _ = carrick_hal::HostSignalBridge::take_pending_for(&*bridge, unblocked_tid.raw());
}

#[derive(Default)]
struct HostWriteEvents {
    begins: Vec<Vec<carrick_guest_mem::HostWriteRange>>,
    finishes: Vec<Vec<carrick_guest_mem::HostWriteRange>>,
}

impl GuestMemory for HostWriteEvents {
    fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        Err(MemoryError::OutOfBounds { address, length })
    }

    fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        Err(MemoryError::OutOfBounds {
            address,
            length: bytes.len(),
        })
    }

    fn begin_host_write(
        &mut self,
        ranges: &[carrick_guest_mem::HostWriteRange],
    ) -> Result<(), MemoryError> {
        self.begins.push(ranges.to_vec());
        Ok(())
    }

    fn finish_host_write(&mut self, ranges: &[carrick_guest_mem::HostWriteRange]) {
        self.finishes.push(ranges.to_vec());
    }
}

fn fail_with_readv_host_write_guard(memory: &mut HostWriteEvents) -> Result<(), LinuxErrno> {
    let ranges = test_host_write_ranges();
    let _guard =
        carrick_guest_mem::HostWriteGuard::new(memory, &ranges).map_err(|_| LINUX_EFAULT)?;
    Err(LINUX_EINVAL)
}

#[test]
fn readv_host_write_guard_finishes_every_exposed_range_on_error() {
    let mut events = HostWriteEvents::default();

    assert_eq!(
        fail_with_readv_host_write_guard(&mut events),
        Err(LINUX_EINVAL)
    );

    let expected = test_host_write_ranges().to_vec();
    assert_eq!(events.begins.as_slice(), std::slice::from_ref(&expected));
    assert_eq!(events.finishes.as_slice(), std::slice::from_ref(&expected));
}

#[test]
fn inet4_ioctl_view_uses_linux_interface_names() {
    let spec = carrick_spec::NetworkNamespaceSpec::bridge_default(
        Some("web".to_string()),
        Vec::new(),
        Vec::new(),
    );
    let model = crate::network::model::LinuxNetworkModel::from_spec(&spec);
    let ifaces = inet4_interfaces_from_model(&model);
    let names: Vec<_> = ifaces.iter().map(|iface| iface.name.as_str()).collect();
    assert_eq!(names, ["lo", "eth0"]);
    assert_eq!(ifaces[0].addr_be, [127, 0, 0, 1]);
    assert_eq!(ifaces[1].addr_be, spec.ipv4.octets());
    assert_eq!(model.links[0].index, 1);
    assert_eq!(model.links[1].index, 2);
}

fn network_surface_model(
    name: &str,
    address: std::net::Ipv4Addr,
    flags: u32,
    mtu: u32,
) -> crate::network::model::LinuxNetworkModel {
    let mut model = crate::network::model::LinuxNetworkModel::isolated();
    let mut uplink = crate::network::model::LinuxNetworkLink::uplink(
        2,
        name.to_owned(),
        [0x02, 0, 0, 0, 0, address.octets()[3]],
    );
    uplink.flags = flags;
    uplink.mtu = mtu;
    model.links.push(uplink);
    model
        .addresses
        .push(crate::network::model::LinuxNetworkAddress::new(
            std::net::IpAddr::V4(address),
            24,
            name.to_owned(),
        ));
    model
}

fn two_roots_for_guest_network_surfaces() -> (
    Arc<crate::kernel::Kernel>,
    crate::kernel::KernelContext,
    crate::kernel::KernelContext,
) {
    use crate::kernel::{Container, LaunchContext, RootBootstrap, RunId};

    let alpha_container = Arc::new(Container::new(LaunchContext::unmanaged(RunId::new(
        "surface-alpha",
    ))));
    let alpha_bootstrap = RootBootstrap::for_reference_model(
        4_810,
        carrick_hal::ThreadId::synthetic_for_tests(4_810),
        "surface-alpha-init".to_owned(),
    )
    .expect("alpha bootstrap")
    .with_container(alpha_container);
    let (kernel, alpha) =
        crate::kernel::Kernel::bootstrap_root(alpha_bootstrap).expect("publish alpha root");

    let beta_container = Arc::new(Container::new(LaunchContext::unmanaged(RunId::new(
        "surface-beta",
    ))));
    let beta = kernel
        .prepare_container_root(
            carrick_hal::ThreadId::synthetic_for_tests(4_820),
            None,
            "surface-beta-init".to_owned(),
            beta_container,
            None,
        )
        .expect("prepare beta root")
        .commit()
        .expect("publish beta root");
    (kernel, alpha, beta)
}

fn dispatch_uname_nodename(
    dispatcher: &mut SyscallDispatcher,
    context: &crate::kernel::KernelContext,
) -> String {
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x1000]);
    assert_eq!(
        dispatcher
            .dispatch(
                context,
                SyscallRequest::new(160, SyscallArgs::from([0x1000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .expect("dispatch uname"),
        DispatchOutcome::Returned { value: 0 },
    );
    let uts = memory.read_bytes(0x1000, 65 * 6).expect("read utsname");
    let nodename = &uts[65..130];
    let end = nodename
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(nodename.len());
    String::from_utf8(nodename[..end].to_vec()).expect("UTF-8 nodename")
}

fn sysfs_link_view(context: &crate::kernel::KernelContext) -> (Vec<String>, String) {
    use carrick_vfs::Vfs;

    let sys = crate::vfs::SysVfs::in_namespace(context.task().net_ns());
    let names = sys
        .readdir("/sys/class/net")
        .expect("read sysfs link directory")
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    let own = context
        .task()
        .net_ns()
        .view()
        .links
        .iter()
        .find(|link| !link.loopback)
        .expect("uplink")
        .name
        .clone();
    let carrick_vfs::VfsHandle::Bytes { contents, .. } = sys
        .open(
            &format!("/sys/class/net/{own}/mtu"),
            carrick_vfs::OpenFlags {
                read: true,
                ..carrick_vfs::OpenFlags::default()
            },
            &carrick_vfs::OpenContext::default(),
        )
        .expect("open sysfs MTU")
    else {
        panic!("sysfs MTU must be a byte-backed file");
    };
    (names, String::from_utf8(contents).expect("UTF-8 sysfs MTU"))
}

fn proc_net_dev(context: &crate::kernel::KernelContext) -> String {
    use carrick_vfs::Vfs;

    let network = context.task().net_ns().view();
    let open_context = carrick_vfs::OpenContext {
        network_model: carrick_vfs::LazyField::from_value(Some(
            Arc::clone(&*network) as Arc<dyn carrick_vfs::FsNetworkView>
        )),
        ..carrick_vfs::OpenContext::default()
    };
    let carrick_vfs::VfsHandle::Bytes { contents, .. } = crate::vfs::ProcVfs::new()
        .open(
            "/proc/net/dev",
            carrick_vfs::OpenFlags {
                read: true,
                ..carrick_vfs::OpenFlags::default()
            },
            &open_context,
        )
        .expect("open proc net dev")
    else {
        panic!("proc net dev must be a byte-backed file");
    };
    String::from_utf8(contents).expect("UTF-8 proc net dev")
}

fn dispatch_socket(
    dispatcher: &mut SyscallDispatcher,
    context: &crate::kernel::KernelContext,
    domain: i32,
    socket_type: i32,
) -> i32 {
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x1000]);
    let DispatchOutcome::Returned { value } = dispatcher
        .dispatch(
            context,
            SyscallRequest::new(
                198,
                SyscallArgs::from([domain as u64, socket_type as u64, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("dispatch socket")
    else {
        panic!("socket must return an fd");
    };
    i32::try_from(value).expect("socket fd")
}

fn rtnetlink_link_dump(
    dispatcher: &mut SyscallDispatcher,
    context: &crate::kernel::KernelContext,
) -> Vec<u8> {
    let fd = dispatch_socket(dispatcher, context, LINUX_AF_NETLINK, LINUX_SOCK_RAW);
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x5000]);
    let mut request = [0u8; 16];
    request[0..4].copy_from_slice(&16u32.to_le_bytes());
    request[4..6].copy_from_slice(&18u16.to_le_bytes()); // RTM_GETLINK
    request[6..8].copy_from_slice(&0x301u16.to_le_bytes()); // REQUEST | DUMP
    request[8..12].copy_from_slice(&1u32.to_le_bytes());
    memory.write_bytes(0x1000, &request).expect("write request");
    assert_eq!(
        dispatcher
            .dispatch(
                context,
                SyscallRequest::new(206, SyscallArgs::from([fd as u64, 0x1000, 16, 0, 0, 0]),),
                &mut memory,
                &reporter,
            )
            .expect("send rtnetlink request"),
        DispatchOutcome::Returned { value: 16 },
    );
    let DispatchOutcome::Returned { value } = dispatcher
        .dispatch(
            context,
            SyscallRequest::new(207, SyscallArgs::from([fd as u64, 0x2000, 0x3000, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .expect("receive rtnetlink reply")
    else {
        panic!("rtnetlink reply must be immediately readable");
    };
    memory
        .read_bytes(0x2000, usize::try_from(value).expect("reply length"))
        .expect("read rtnetlink reply")
}

fn ioctl_link_flags_and_mtu(
    dispatcher: &mut SyscallDispatcher,
    context: &crate::kernel::KernelContext,
    name: &str,
) -> (u16, i32) {
    let fd = dispatch_socket(dispatcher, context, LINUX_AF_INET, LINUX_SOCK_DGRAM);
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x2000]);
    let mut ifreq = [0u8; 40];
    ifreq[..name.len()].copy_from_slice(name.as_bytes());

    memory.write_bytes(0x1000, &ifreq).expect("write ifreq");
    assert_eq!(
        dispatcher
            .dispatch(
                context,
                SyscallRequest::new(
                    29,
                    SyscallArgs::from([fd as u64, LINUX_SIOCGIFFLAGS, 0x1000, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("dispatch SIOCGIFFLAGS"),
        DispatchOutcome::Returned { value: 0 },
    );
    let flag_bytes = memory.read_bytes(0x1010, 2).expect("read flags");
    let flags = u16::from_le_bytes([flag_bytes[0], flag_bytes[1]]);

    memory.write_bytes(0x1000, &ifreq).expect("reset ifreq");
    assert_eq!(
        dispatcher
            .dispatch(
                context,
                SyscallRequest::new(
                    29,
                    SyscallArgs::from([fd as u64, LINUX_SIOCGIFMTU, 0x1000, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .expect("dispatch SIOCGIFMTU"),
        DispatchOutcome::Returned { value: 0 },
    );
    let mtu_bytes = memory.read_bytes(0x1010, 4).expect("read MTU");
    let mtu = i32::from_le_bytes([mtu_bytes[0], mtu_bytes[1], mtu_bytes[2], mtu_bytes[3]]);
    (flags, mtu)
}

#[test]
fn two_live_containers_project_mutated_uts_and_netns_through_guest_surfaces() {
    let (_kernel, alpha, beta) = two_roots_for_guest_network_surfaces();
    let alpha_flags = carrick_abi::LINUX_IFF_UP
        | carrick_abi::LINUX_IFF_POINTOPOINT
        | carrick_abi::LINUX_IFF_NOARP;
    let beta_flags = carrick_abi::LINUX_IFF_UP
        | carrick_abi::LINUX_IFF_BROADCAST
        | carrick_abi::LINUX_IFF_PROMISC;
    let alpha_model = network_surface_model(
        "alpha0",
        std::net::Ipv4Addr::new(10, 81, 0, 2),
        alpha_flags,
        1401,
    );
    let beta_model = network_surface_model(
        "beta0",
        std::net::Ipv4Addr::new(10, 82, 0, 2),
        beta_flags,
        9001,
    );

    // Mutate after both roots exist: this catches a shared initial namespace,
    // stale launch snapshot, or dispatcher-global projection.
    alpha.task().uts_ns().set_nodename("alpha-mutated");
    beta.task().uts_ns().set_nodename("beta-mutated");
    alpha.task().net_ns().publish(alpha_model.clone());
    beta.task().net_ns().publish(beta_model.clone());

    let mut alpha_dispatcher = SyscallDispatcher::new();
    alpha_dispatcher.set_container(alpha.container());
    let mut beta_dispatcher = SyscallDispatcher::new();
    beta_dispatcher.set_container(beta.container());

    assert_eq!(
        dispatch_uname_nodename(&mut alpha_dispatcher, &alpha),
        "alpha-mutated"
    );
    assert_eq!(
        dispatch_uname_nodename(&mut beta_dispatcher, &beta),
        "beta-mutated"
    );

    assert_eq!(
        sysfs_link_view(&alpha),
        (vec!["lo".into(), "alpha0".into()], "1401\n".into())
    );
    assert_eq!(
        sysfs_link_view(&beta),
        (vec!["lo".into(), "beta0".into()], "9001\n".into())
    );

    let alpha_proc = proc_net_dev(&alpha);
    let beta_proc = proc_net_dev(&beta);
    assert!(alpha_proc.contains("alpha0:") && !alpha_proc.contains("beta0:"));
    assert!(beta_proc.contains("beta0:") && !beta_proc.contains("alpha0:"));

    let alpha_netlink = rtnetlink_link_dump(&mut alpha_dispatcher, &alpha);
    let beta_netlink = rtnetlink_link_dump(&mut beta_dispatcher, &beta);
    assert!(alpha_netlink.windows(7).any(|bytes| bytes == b"alpha0\0"));
    assert!(!alpha_netlink.windows(6).any(|bytes| bytes == b"beta0\0"));
    assert!(beta_netlink.windows(6).any(|bytes| bytes == b"beta0\0"));
    assert!(!beta_netlink.windows(7).any(|bytes| bytes == b"alpha0\0"));

    assert_eq!(
        ioctl_link_flags_and_mtu(&mut alpha_dispatcher, &alpha, "alpha0"),
        (alpha_flags as u16, 1401),
    );
    assert_eq!(
        ioctl_link_flags_and_mtu(&mut beta_dispatcher, &beta, "beta0"),
        (beta_flags as u16, 9001),
    );
}

fn test_directory_open_file(path: &str) -> OpenFile {
    let metadata = RootFsMetadata {
        path: Path::new(path).to_path_buf(),
        kind: RootFsEntryKind::Directory,
        mode: 0o755,
        size: 0,
    };
    OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::Directory {
            path: path.to_owned(),
            metadata,
            listing: DirListing::Pending,
            offset: 0,
            base: OpenDescriptionBase::new(0),
            trusted_host_dir: None,
        })),
        LINUX_O_RDONLY,
        0,
    )
}

#[test]
fn chroot_rebases_absolute_resolution() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend.make_dir("/jail").unwrap();
    backend
        .set_file_contents("/jail/chroot02_testfile", b"payload".to_vec())
        .unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    dispatcher
        .capture_one_task_context()
        .unwrap()
        .resources()
        .fs_context()
        .set_chroot_root(Some("/jail".to_owned()));

    assert_eq!(
        dispatcher
            .resolve_at_path(LINUX_AT_FDCWD, "/chroot02_testfile")
            .unwrap(),
        "/jail/chroot02_testfile"
    );
    assert!(
        dispatcher
            .layered_metadata("/jail/chroot02_testfile")
            .is_ok()
    );
}

#[test]
fn chroot_no_search_permission_precedes_capability_error() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/jail").unwrap();
    backend.set_mode("/jail", 0o600).unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    dispatcher.set_credentials(carrick_abi::NsUid::new(1000), carrick_abi::NsGid::new(1000));
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/jail\0").unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(51, SyscallArgs::from([0x4000, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EACCES)
    );
}

#[test]
fn truncate_follows_final_symlink_cycle_to_eloop() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.symlink("testsymlink2", "/testsymlink1").unwrap();
    backend.symlink("testsymlink1", "/testsymlink2").unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/testsymlink1\0").unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(45, SyscallArgs::from([0x4000, 256, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::errno(crate::linux_abi::LINUX_ELOOP)
    );
}

// === Trusted-dirfd fast lane (`--fs host`) ===

/// Host-backend dispatcher over a fixture walk tree:
/// `/walk/{file.txt, sub/deep.txt, link -> file.txt, fifo,
/// .carrick-lnkown.ghost}`. The sidecar name must stay invisible to the
/// guest; the FIFO exercises the never-blocking-open invariant.
#[cfg(target_os = "macos")]
fn trusted_lane_fixture() -> (tempfile::TempDir, SyscallDispatcher) {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/walk").unwrap();
    backend.make_dir("/walk/sub").unwrap();
    backend
        .set_file_contents("/walk/file.txt", b"hello lane".to_vec())
        .unwrap();
    backend
        .set_file_contents("/walk/sub/deep.txt", b"deep".to_vec())
        .unwrap();
    backend.symlink("file.txt", "/walk/link").unwrap();
    backend.create_fifo("/walk/fifo", 0o644).unwrap();
    backend
        .set_file_contents("/walk/.carrick-lnkown.ghost", b"sidecar".to_vec())
        .unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    (scratch, dispatcher)
}

/// LTP mknod04 semantics: a non-directory created in a setgid parent inherits
/// that parent's gid, but must not acquire S_ISGID unless the caller requested
/// it. Use Carrick's socket-node marker so the mode is deterministic even when
/// macOS refuses an unprivileged S_ISGID chmod on a real FIFO.
#[cfg(target_os = "macos")]
#[test]
fn mknodat_special_node_in_setgid_parent_inherits_gid_without_setgid() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/setgid-parent").unwrap();
    backend
        .set_owner(
            "/setgid-parent",
            Some(carrick_abi::NsUid::new(1234)),
            Some(carrick_abi::NsGid::new(11)),
        )
        .unwrap();
    // Force the guest-visible mode through the backend's metadata xattr: macOS
    // may clear a native directory S_ISGID bit when its real host gid differs.
    // The creator is not the guest owner and retains traversal via other+rwx.
    backend.set_mode("/setgid-parent", 0o2677).unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    dispatcher.set_credentials(
        carrick_abi::NsUid::new(65534),
        carrick_abi::NsGid::new(65534),
    );
    let parent = dispatcher
        .layered_metadata("/setgid-parent")
        .expect("setgid parent metadata");
    assert_ne!(parent.mode & 0o2000, 0, "fixture parent must be setgid");
    assert_eq!(
        dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .get_owner("/setgid-parent")
            .map(|(_, gid)| gid),
        Some(carrick_abi::NsGid::new(11)),
        "fixture parent must carry gid 11"
    );
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory
        .write_bytes(0x4000, b"/setgid-parent/socket-node\0")
        .unwrap();

    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            33,
            [
                LINUX_AT_FDCWD,
                0x4000,
                (LINUX_S_IFSOCK | 0o400) as u64,
                0,
                0,
                0,
            ],
        ),
        0,
        "mknodat socket node"
    );

    let stat = dispatcher
        .path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            LINUX_AT_FDCWD,
            "/setgid-parent/socket-node",
            LINUX_AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert_eq!(stat.gid, carrick_abi::NsGid::new(11), "inherit parent gid");
    assert_eq!(stat.mode & 0o2000, 0, "do not add unrequested S_ISGID");
}

/// CPython pathlib strict resolution: both stat ABIs must propagate ELOOP for
/// a final-component symlink cycle instead of misclassifying it as dangling.
#[cfg(target_os = "macos")]
#[test]
fn stat_following_final_symlink_cycle_returns_eloop() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.symlink("loop/inside", "/loop").unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/loop\0").unwrap();
    let expected = -i64::from(crate::linux_abi::LINUX_ELOOP.get());

    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            79,
            [LINUX_AT_FDCWD, 0x4000, 0x4100, 0, 0, 0],
        ),
        expected,
        "newfstatat must preserve final-cycle ELOOP"
    );
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            291,
            [
                LINUX_AT_FDCWD,
                0x4000,
                0,
                carrick_abi::LINUX_STATX_BASIC_STATS as u64,
                0x4200,
                0,
            ],
        ),
        expected,
        "statx must preserve final-cycle ELOOP"
    );
}

#[cfg(target_os = "macos")]
fn lane_syscall(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut LinearMemory,
    nr: u64,
    args: [u64; 6],
) -> i64 {
    let reporter = CompatReporter::default();
    match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        DispatchOutcome::Errno { errno } => -i64::from(errno.get()),
        other => panic!("unexpected dispatch outcome: {other:?}"),
    }
}

#[cfg(target_os = "macos")]
fn lane_openat(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut LinearMemory,
    dirfd: u64,
    path: &str,
    flags: u64,
) -> i64 {
    memory
        .write_bytes(0x4000, format!("{path}\0").as_bytes())
        .unwrap();
    lane_syscall(dispatcher, memory, 56, [dirfd, 0x4000, flags, 0, 0, 0])
}

#[cfg(target_os = "macos")]
fn lane_dir_is_trusted(dispatcher: &SyscallDispatcher, fd: i64) -> bool {
    let open_file = dispatcher.open_file(fd as i32).unwrap();
    matches!(
        crate::kernel::FileDescription::inspect(&open_file.description).as_deref(),
        Some(OpenDescription::Directory {
            trusted_host_dir: Some(_),
            ..
        })
    )
}

/// Drain getdents64 through the dispatcher and parse the guest-visible
/// `(name, d_type)` records (dot entries included).
#[cfg(target_os = "macos")]
fn lane_getdents(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut LinearMemory,
    fd: i64,
) -> Vec<(String, u8)> {
    let mut out = Vec::new();
    loop {
        let n = lane_syscall(dispatcher, memory, 61, [fd as u64, 0x8000, 4096, 0, 0, 0]);
        assert!(n >= 0, "getdents64 failed: {n}");
        if n == 0 {
            break;
        }
        let buf = memory.read_bytes(0x8000, n as usize).unwrap();
        let mut pos = 0usize;
        while pos < buf.len() {
            let reclen = u16::from_le_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            let d_type = buf[pos + 18];
            let name_bytes = &buf[pos + LINUX_DIRENT64_HEADER_SIZE..pos + reclen];
            let end = name_bytes.iter().position(|&b| b == 0).unwrap();
            out.push((
                String::from_utf8(name_bytes[..end].to_vec()).unwrap(),
                d_type,
            ));
            pos += reclen;
        }
    }
    out
}

/// `lane_getdents`'s identity twin: the guest-visible `(name, d_ino)` records.
#[cfg(target_os = "macos")]
fn lane_getdents_inos(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut LinearMemory,
    fd: i64,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    loop {
        let n = lane_syscall(dispatcher, memory, 61, [fd as u64, 0x8000, 4096, 0, 0, 0]);
        assert!(n >= 0, "getdents64 failed: {n}");
        if n == 0 {
            break;
        }
        let buf = memory.read_bytes(0x8000, n as usize).unwrap();
        let mut pos = 0usize;
        while pos < buf.len() {
            let d_ino = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
            let reclen = u16::from_le_bytes([buf[pos + 16], buf[pos + 17]]) as usize;
            let name_bytes = &buf[pos + LINUX_DIRENT64_HEADER_SIZE..pos + reclen];
            let end = name_bytes.iter().position(|&b| b == 0).unwrap();
            out.push((
                String::from_utf8(name_bytes[..end].to_vec()).unwrap(),
                d_ino,
            ));
            pos += reclen;
        }
    }
    out
}

#[cfg(target_os = "macos")]
#[test]
fn trusted_dirfd_lane_serves_walk_and_recurses() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    let root = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk",
        LINUX_O_DIRECTORY,
    );
    assert!(root >= 0, "open /walk: {root}");
    assert!(
        lane_dir_is_trusted(&dispatcher, root),
        "absolute O_DIRECTORY open must seed the trusted lane"
    );

    let sub = lane_openat(
        &mut dispatcher,
        &mut memory,
        root as u64,
        "sub",
        LINUX_O_DIRECTORY,
    );
    assert!(sub >= 0, "openat(root, sub): {sub}");
    assert!(
        lane_dir_is_trusted(&dispatcher, sub),
        "a lane-served child directory must itself be trusted (walk recursion)"
    );

    let file = lane_openat(&mut dispatcher, &mut memory, sub as u64, "deep.txt", 0);
    assert!(file >= 0, "openat(sub, deep.txt): {file}");
    {
        let open_file = dispatcher.open_file(file as i32).unwrap();
        let open = crate::kernel::FileDescription::inspect(&open_file.description)
            .expect("open description");
        assert!(
            matches!(&*open, OpenDescription::HostFile { .. }),
            "lane-served regular file must be a HostFile, got {open:?}"
        );
    }
    // The served fd carries the real bytes.
    let n = lane_syscall(
        &mut dispatcher,
        &mut memory,
        63,
        [file as u64, 0x9000, 64, 0, 0, 0],
    );
    assert_eq!(n, 4);
    assert_eq!(memory.read_bytes(0x9000, 4).unwrap(), b"deep");

    // A missing single component is authoritative ENOENT from the lane.
    assert_eq!(
        lane_openat(&mut dispatcher, &mut memory, root as u64, "nope", 0),
        -i64::from(LINUX_ENOENT.get())
    );
    // O_DIRECTORY of a regular child is authoritative ENOTDIR.
    assert_eq!(
        lane_openat(
            &mut dispatcher,
            &mut memory,
            root as u64,
            "file.txt",
            LINUX_O_DIRECTORY
        ),
        -i64::from(LINUX_ENOTDIR.get())
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_mkdirat_existing_root_returns_eexist() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    for (address, path) in [(0x4200, "/"), (0x4300, "///")] {
        memory
            .write_bytes(address, format!("{path}\0").as_bytes())
            .unwrap();
        let result = lane_syscall(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, address, 0o755, 0, 0, 0],
        );
        assert_eq!(result, -i64::from(LINUX_EEXIST.get()), "mkdirat({path:?})");
    }
}

mod serial_host {
    #[cfg(target_os = "macos")]
    use super::*;

    /// Cached-lower form of the walk fixture: the immutable image tree is a
    /// real host directory and the writable host overlay starts sparse.
    #[cfg(target_os = "macos")]
    fn trusted_lower_lane_fixture() -> (tempfile::TempDir, tempfile::TempDir, SyscallDispatcher) {
        let lower = tempfile::tempdir().unwrap();
        let upper = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(lower.path().join("walk/sub")).unwrap();
        std::fs::write(lower.path().join("walk/file.txt"), b"lower file").unwrap();
        std::fs::write(lower.path().join("walk/sub/deep.txt"), b"deep").unwrap();
        std::os::unix::fs::symlink("file.txt", lower.path().join("walk/link")).unwrap();
        let lower_metadata =
            carrick_vfs::fs_backend::HostFsBackend::attach(lower.path(), std::sync::Arc::default())
                .unwrap();
        lower_metadata.set_mode("/walk/file.txt", 0o4711).unwrap();
        lower_metadata
            .set_owner(
                "/walk/file.txt",
                Some(carrick_abi::NsUid::new(7)),
                Some(carrick_abi::NsGid::new(9)),
            )
            .unwrap();
        drop(lower_metadata);

        let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
        let mut overlay = carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap();
        overlay.enable_sparse_upper_fast_miss();
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(overlay));
        dispatcher.set_rootfs_layer(rootfs);
        (lower, upper, dispatcher)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_immutable_lower_serves_walk_recursively_while_upper_is_unchanged() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        let root = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_DIRECTORY,
        );
        assert!(root >= 0, "open lower /walk: {root}");
        assert!(
            lane_dir_is_trusted(&dispatcher, root),
            "an upper-absent immutable-lower directory must seed the trusted lane"
        );

        let sub = lane_openat(
            &mut dispatcher,
            &mut memory,
            root as u64,
            "sub",
            LINUX_O_DIRECTORY,
        );
        assert!(sub >= 0, "open lower sub: {sub}");
        assert!(
            lane_dir_is_trusted(&dispatcher, sub),
            "unchanged sparse-upper state must propagate lower trust"
        );

        let file = lane_openat(&mut dispatcher, &mut memory, sub as u64, "deep.txt", 0);
        assert!(file >= 0, "open lower deep.txt: {file}");
        let n = lane_syscall(
            &mut dispatcher,
            &mut memory,
            63,
            [file as u64, 0x9000, 64, 0, 0, 0],
        );
        assert_eq!(n, 4);
        assert_eq!(memory.read_bytes(0x9000, 4).unwrap(), b"deep");
    }

    /// A regular child of a trusted lower directory must inherit the lower
    /// provenance. Every fd metadata setter must copy up and leave the
    /// shared host cache entry byte-for-byte and metadata-for-metadata as it
    /// was before the openat walk.
    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_lower_openat_child_fd_metadata_keeps_lower_unchanged() {
        use carrick_vfs::fs_backend::FsBackend as _;
        use std::os::unix::fs::MetadataExt as _;
        for operation in ["fchmod", "fchown", "futimens"] {
            let (lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
            let file_path = lower.path().join("walk/file.txt");
            let before = std::fs::metadata(&file_path).unwrap();
            let lower_backend = carrick_vfs::fs_backend::HostFsBackend::attach(
                lower.path(),
                std::sync::Arc::default(),
            )
            .unwrap();
            let before_guest = (
                lower_backend.metadata("/walk/file.txt").unwrap().mode,
                lower_backend.get_owner("/walk/file.txt").unwrap(),
            );
            let bytes = std::fs::read(&file_path).unwrap();
            let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
            let root = lane_openat(
                &mut dispatcher,
                &mut memory,
                LINUX_AT_FDCWD,
                "/walk",
                LINUX_O_DIRECTORY,
            );
            assert!(root >= 0 && lane_dir_is_trusted(&dispatcher, root));
            let fd = lane_openat(&mut dispatcher, &mut memory, root as u64, "file.txt", 0);
            assert!(fd >= 0, "trusted lower child openat: {fd}");
            let open_file = dispatcher.open_file(fd as i32).unwrap();
            let lower_tag = open_file.description.inspect_kind(|open| matches!(open, OpenDescription::HostFile { host_fd, .. } if host_fd.is_immutable_lower()));
            // utimensat(fd, NULL, times, 0) is Linux's futimens form.
            memory
                .write_bytes(0x5000, &1_100_000_000_i64.to_le_bytes())
                .unwrap();
            memory
                .write_bytes(0x5008, &200_000_001_i64.to_le_bytes())
                .unwrap();
            memory
                .write_bytes(0x5010, &1_200_000_000_i64.to_le_bytes())
                .unwrap();
            memory
                .write_bytes(0x5018, &300_000_001_i64.to_le_bytes())
                .unwrap();
            let (number, args) = match operation {
                "fchmod" => (52, [fd as u64, 0o600, 0, 0, 0, 0]),
                "fchown" => (55, [fd as u64, 42, 84, 0, 0, 0]),
                _ => (88, [fd as u64, 0, 0x5000, 0, 0, 0]),
            };
            assert_eq!(
                lane_syscall(&mut dispatcher, &mut memory, number, args),
                0,
                "{operation}"
            );
            let guest = dispatcher.fd_stat_record(fd as i32).unwrap();
            match operation {
                "fchmod" => assert_eq!(guest.mode & 0o7777, 0o600),
                "fchown" => assert_eq!((guest.uid.raw(), guest.gid.raw()), (42, 84)),
                _ => assert_eq!(guest.mtime, (1_200_000_000, 300_000_001)),
            }
            let after = std::fs::metadata(&file_path).unwrap();
            let after_guest = (
                lower_backend.metadata("/walk/file.txt").unwrap().mode,
                lower_backend.get_owner("/walk/file.txt").unwrap(),
            );
            assert_eq!(std::fs::read(&file_path).unwrap(), bytes, "{operation}");
            assert_eq!(
                after_guest, before_guest,
                "{operation}: changed the lower's guest metadata xattrs",
            );
            assert_eq!(
                (
                    after.mode(),
                    after.uid(),
                    after.gid(),
                    after.mtime(),
                    after.mtime_nsec()
                ),
                (
                    before.mode(),
                    before.uid(),
                    before.gid(),
                    before.mtime(),
                    before.mtime_nsec()
                ),
                "{operation}: trusted openat metadata changed the immutable lower",
            );
            assert_eq!(
                lower_tag,
                Some(true),
                "{operation}: openat child lost lower provenance"
            );
        }
        // A write-intent child must leave the trusted lower lane and open
        // through the layered copy-up path before it can be written.
        let (lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let file_path = lower.path().join("walk/file.txt");
        let bytes = std::fs::read(&file_path).unwrap();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let root = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_DIRECTORY,
        );
        assert!(root >= 0 && lane_dir_is_trusted(&dispatcher, root));
        let fd = lane_openat(
            &mut dispatcher,
            &mut memory,
            root as u64,
            "file.txt",
            LINUX_O_RDWR,
        );
        assert!(fd >= 0, "write-intent openat: {fd}");
        let open_file = dispatcher.open_file(fd as i32).unwrap();
        let lower_tag = open_file.description.inspect_kind(|open| matches!(open, OpenDescription::HostFile { host_fd, .. } if host_fd.is_immutable_lower()));
        memory.write_bytes(0x9000, b"UP").unwrap();
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                64,
                [fd as u64, 0x9000, 2, 0, 0, 0]
            ),
            2,
            "write-intent child write",
        );
        assert_eq!(
            std::fs::read(&file_path).unwrap(),
            bytes,
            "write-intent openat wrote the lower cache"
        );
        assert_eq!(
            lower_tag,
            Some(false),
            "write-intent openat adopted the immutable lower",
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_immutable_lower_falls_back_after_an_upper_shadow() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let root = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_DIRECTORY,
        );
        assert!(root >= 0 && lane_dir_is_trusted(&dispatcher, root));

        dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .set_file_contents("/walk/file.txt", b"upper file".to_vec())
            .unwrap();

        let file = lane_openat(&mut dispatcher, &mut memory, root as u64, "file.txt", 0);
        assert!(file >= 0, "open upper shadow through lower dirfd: {file}");
        let n = lane_syscall(
            &mut dispatcher,
            &mut memory,
            63,
            [file as u64, 0x9000, 64, 0, 0, 0],
        );
        assert_eq!(n, 10);
        assert_eq!(
            memory.read_bytes(0x9000, 10).unwrap(),
            b"upper file",
            "a stale lower anchor must not bypass the writable shadow"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_immutable_lower_stat_preserves_layered_guest_identity() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let root = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_DIRECTORY,
        );
        assert!(root >= 0 && lane_dir_is_trusted(&dispatcher, root));

        let fast = dispatcher
            .path_stat_record(
                &dispatcher.exact_signal_context_for_test(),
                root as u64,
                "file.txt",
                LINUX_AT_SYMLINK_NOFOLLOW,
            )
            .unwrap();
        let slow = dispatcher
            .path_stat_record(
                &dispatcher.exact_signal_context_for_test(),
                LINUX_AT_FDCWD,
                "/walk/file.txt",
                LINUX_AT_SYMLINK_NOFOLLOW,
            )
            .unwrap();
        assert_eq!(fast, slow, "trusted lower stat must equal layered stat");
        assert_eq!(fast.mode & 0o7777, 0o4711);
    }

    /// LTP `creat05` shape: the test `mkdir`s its own scratch directory (which
    /// only the WRITABLE upper holds — the immutable lower never had it), fills
    /// it with thousands of files, and then `open(O_DIRECTORY)`s it through the
    /// harness. An upper-only directory under an immutable lower must seed the
    /// trusted lane exactly like a lower-only one: the lower's absence is
    /// permanent, so the upper dirfd IS the merged namespace for that subtree.
    /// Before this landed the open fell to the layered path and enumerated
    /// every child (fstatat + open + flistxattr + close each) on EVERY open.
    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_upper_only_directory_seeds_the_lane_and_streams() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        memory.write_bytes(0x4200, b"/walk/scratch\0").unwrap();
        let mk = lane_syscall(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4200, 0o755, 0, 0, 0],
        );
        assert_eq!(mk, 0, "mkdirat /walk/scratch: {mk}");
        for name in ["a.txt", "b.txt"] {
            let fd = lane_openat(
                &mut dispatcher,
                &mut memory,
                LINUX_AT_FDCWD,
                &format!("/walk/scratch/{name}"),
                LINUX_O_CREAT | LINUX_O_WRONLY,
            );
            assert!(fd >= 0, "create {name}: {fd}");
            memory.write_bytes(0x9000, name.as_bytes()).unwrap();
            let n = lane_syscall(
                &mut dispatcher,
                &mut memory,
                64,
                [fd as u64, 0x9000, name.len() as u64, 0, 0, 0],
            );
            assert_eq!(n, name.len() as i64);
            assert_eq!(
                lane_syscall(&mut dispatcher, &mut memory, 57, [fd as u64, 0, 0, 0, 0, 0]),
                0
            );
        }

        let dir = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk/scratch",
            LINUX_O_DIRECTORY,
        );
        assert!(dir >= 0, "open upper-only /walk/scratch: {dir}");
        assert!(
            lane_dir_is_trusted(&dispatcher, dir),
            "an upper-only directory whose lower is permanently absent must seed the trusted lane"
        );

        // Children resolve through the upper dirfd.
        let file = lane_openat(&mut dispatcher, &mut memory, dir as u64, "a.txt", 0);
        assert!(file >= 0, "open a.txt through the upper dirfd: {file}");
        let n = lane_syscall(
            &mut dispatcher,
            &mut memory,
            63,
            [file as u64, 0x9100, 64, 0, 0, 0],
        );
        assert_eq!(n, 5);
        assert_eq!(memory.read_bytes(0x9100, 5).unwrap(), b"a.txt");
        let missing = lane_openat(&mut dispatcher, &mut memory, dir as u64, "nope", 0);
        assert_eq!(missing, -i64::from(LINUX_ENOENT.get()));

        // The listing equals the layered truth.
        let mut streamed = lane_getdents(&mut dispatcher, &mut memory, dir);
        streamed.retain(|(n, _)| n != "." && n != "..");
        streamed.sort();
        let mut layered: Vec<(String, u8)> = carrick_vfs::overlay::layered_directory_entries(
            dispatcher.fs.rootfs_vfs.overlay.as_ref(),
            dispatcher.fs.rootfs_vfs.rootfs.as_ref(),
            "/walk/scratch",
        )
        .unwrap()
        .into_iter()
        .map(|e| (e.name, linux_dirent_type(e.metadata.kind)))
        .collect();
        layered.sort();
        assert_eq!(streamed, layered);
        assert_eq!(streamed.len(), 2);

        // A MERGED directory (lower + upper contributions) still takes the
        // exact layered path: /walk itself now has an upper child.
        let merged = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_DIRECTORY,
        );
        assert!(merged >= 0);
        let mut listed = lane_getdents(&mut dispatcher, &mut memory, merged);
        listed.retain(|(n, _)| n != "." && n != "..");
        let names: Vec<&str> = listed.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"scratch"), "{names:?}");
        assert!(names.contains(&"file.txt"), "{names:?}");
        assert!(names.contains(&"sub"), "{names:?}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_mkdirat_under_resolved_parent_zero_openat_budget() {
        let (_scratch, mut dispatcher) = trusted_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        // Warm up / resolve parent directory fd in dentry cache
        let parent_dfd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_RDONLY | LINUX_O_DIRECTORY,
        );
        assert!(parent_dfd >= 0, "open /walk: {parent_dfd}");

        carrick_vfs::fs_backend::host::reset_test_host_openat_count();
        carrick_vfs::fs_backend::host::reset_test_host_stat_count();

        memory.write_bytes(0x4200, b"new_child\0").unwrap();
        let mk = lane_syscall(
            &mut dispatcher,
            &mut memory,
            34, // mkdirat
            [parent_dfd as u64, 0x4200, 0o755, 0, 0, 0],
        );
        assert_eq!(mk, 0, "mkdirat /walk/new_child: {mk}");

        let opens = carrick_vfs::fs_backend::host::test_host_openat_count();
        let stats = carrick_vfs::fs_backend::host::test_host_stat_count();

        assert_eq!(
            opens, 0,
            "mkdirat under resolved parent issued {opens} host openat calls (budget 0)"
        );
        // Exact, not a bound: the budget is the single `libc::fstatat` in
        // `RootFsVfs::mkdir_admitted` that probes the leaf for an existing entry.
        // `<= 1` silently accepted 0 when that counter was compiled out of
        // carrick-vfs, so a regression that adds a counted stat here must fail.
        assert_eq!(
            stats, 1,
            "mkdirat under resolved parent issued {stats} host stat calls (budget 1)"
        );
    }

    /// Exhaustive host-syscall budget for the three namespace operations the
    /// 2026-09-24 workload census ranked costliest on `--fs host` (openat
    /// 49.5 us/call, unlinkat 128 us, renameat 260 us). Every host BSD syscall
    /// the process makes is counted (`host_bsd_syscall_count`), so a raw
    /// `libc::` call in any layer is on the ledger. Budgets are per guest
    /// operation, averaged over `N` warm operations on distinct names in a
    /// three-deep directory; each is the essential host call(s) plus the
    /// namespace-transaction leaf probes, nothing else:
    ///
    /// - `openat(O_RDONLY)` + `close` (4): leaf `fstatat`, `openat`, one
    ///   `fstat` of the new fd, `close`. Was 5: EL1 registration re-`fstat`ed
    ///   the descriptor whose identity the open had just read.
    /// - `openat(O_CREAT)` + `close` (7): canonicalize leaf probe, parent
    ///   `fstatat` (setgid group), one admitted leaf probe, `openat`, the
    ///   backend's regular-file `fstat` and the VFS identity `fstat` of the
    ///   new fd, `close`. Was 16: four parent-dirfd `fstat`s per create (two
    ///   transactions x resolve + revalidate), four more `fstat`s of the new
    ///   fd (sparse-extent reset, dentry invalidation, description inode, EL1
    ///   registration) and a doubled `lookup_kind` miss probe.
    /// - `unlinkat` (3): target identity `fstatat` (hardlink inode record),
    ///   admitted-entry `fstatat`, `unlinkat`. Was 12: an executable-display
    ///   identity lookup (`fstatat` x2, `openat`, `fstat` x2, `close`) ran for
    ///   every unlink although no retained executable named the path, plus
    ///   two parent `fstat`s.
    /// - `renameat` same directory (5): admitted-entry `fstatat` for both
    ///   names, the backend's hardlink same-object `fstatat` pair, `renameat`.
    ///   Cross directory (7) adds the destination's canonicalize probe and the
    ///   parent-marker `fgetxattr`. Was 29.7 / 34: two executable identity
    ///   lookups, four parent `fstat`s, the marker `fgetxattr` on a same-parent
    ///   move, and a global directory-cache flush on every FILE rename that
    ///   made the next path walk re-open every directory component.
    ///
    /// Debug builds add two `fcntl`s to each open (the nonblocking
    /// `debug_assert` and std's `OwnedFd` drop check); they are budgeted as
    /// such, not hidden.
    ///
    /// Semantics are asserted alongside: each rename is a move (old name
    /// ENOENT, new name opens), each unlink removes the name.
    #[cfg(target_os = "macos")]
    #[test]
    fn namespace_linkat_preserves_source_error_priority() {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::write(scratch.path().join("notdir"), b"x").unwrap();
        let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        memory.write_bytes(0x4000, b"/missing-source\0").unwrap();
        for (target, dirfd) in [("/notdir/target", LINUX_AT_FDCWD), ("target", 999)] {
            memory
                .write_bytes(0x4100, format!("{target}\0").as_bytes())
                .unwrap();
            assert_eq!(
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    37,
                    [LINUX_AT_FDCWD, 0x4000, dirfd, 0x4100, 0, 0]
                ),
                -i64::from(LINUX_ENOENT.get()),
                "missing source must precede target validation: {target}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn namespace_rename_directory_symlink_keeps_executable_display() {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::create_dir(scratch.path().join("real")).unwrap();
        std::fs::write(scratch.path().join("real/app"), b"elf").unwrap();
        std::os::unix::fs::symlink("real", scratch.path().join("alias")).unwrap();
        let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        let executable = crate::dispatch::executable_authority::ExecSource::shared(
            std::sync::Arc::from(&b"elf"[..]),
            carrick_vfs::fs_backend::fresh_file_object_id(),
            "/alias/app".into(),
            0o755,
            carrick_abi::NsUid::ROOT,
            carrick_abi::NsGid::ROOT,
        )
        .into_current(&dispatcher.fs.executable_authorities);
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        memory.write_bytes(0x4000, b"/alias\0").unwrap();
        memory.write_bytes(0x4100, b"/moved-alias\0").unwrap();
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                38,
                [LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4100, 0, 0]
            ),
            0
        );
        assert_eq!(executable.display_path(), "/moved-alias/app");
        assert_eq!(
            std::fs::read_link(scratch.path().join("moved-alias")).unwrap(),
            std::path::Path::new("real")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn namespace_linkat_path_visit_budget() {
        let scratch = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(scratch.path().join("a/b/c/d")).unwrap();
        std::fs::write(scratch.path().join("a/b/c/d/source"), b"x").unwrap();
        let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        memory.write_bytes(0x4000, b"/a/b/c/d/source\0").unwrap();
        memory.write_bytes(0x4100, b"/a/b/c/d/target\0").unwrap();
        dispatcher
            .fs
            .rootfs_vfs
            .dentry_cache
            .reset_path_visit_count();
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                37,
                [LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4100, 0, 0]
            ),
            0
        );
        let visits = dispatcher.fs.rootfs_vfs.dentry_cache.path_visit_count();
        assert!(
            visits <= 8,
            "linkat made {visits} dentry-stage path visits (budget 8)"
        );
        assert_eq!(visits, 4, "one shared four-component parent resolution");
        let source = std::fs::metadata(scratch.path().join("a/b/c/d/source")).unwrap();
        let target = std::fs::metadata(scratch.path().join("a/b/c/d/target")).unwrap();
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            (source.dev(), source.ino(), source.nlink()),
            (target.dev(), target.ino(), 2)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn namespace_ops_host_syscall_budget() {
        use carrick_vfs::fs_backend::host::host_bsd_syscall_count;
        const N: u64 = 32;
        let scratch = tempfile::tempdir().unwrap();
        let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
        for dir in ["/a", "/a/b", "/a/b/c", "/a/b/d"] {
            backend.make_dir(dir).unwrap();
        }
        for i in 0..N + 1 {
            backend
                .set_file_contents(&format!("/a/b/c/f{i}"), b"x".to_vec())
                .unwrap();
        }
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let creat = LINUX_O_CREAT | LINUX_O_WRONLY;
        let set = |memory: &mut LinearMemory, at: u64, path: &str| {
            memory
                .write_bytes(at, format!("{path}\0").as_bytes())
                .unwrap();
        };
        // Each phase: `op(i)` for i in 1..=N, returning the guest result.
        let measure = |dispatcher: &mut SyscallDispatcher,
                       memory: &mut LinearMemory,
                       op: &mut dyn FnMut(&mut SyscallDispatcher, &mut LinearMemory, u64)|
         -> u64 {
            let before = host_bsd_syscall_count();
            for i in 1..=N {
                op(dispatcher, memory, i);
            }
            let after = host_bsd_syscall_count();
            // One syscall is the first reading's own proc_pidinfo.
            after - before - 1
        };
        // Warm every layer (dentry, dir-fd caches, markers) with op 0.
        set(&mut memory, 0x4000, "/a/b/c/f0");
        let fd = lane_syscall(
            &mut dispatcher,
            &mut memory,
            56,
            [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0],
        );
        assert!(fd >= 0);
        assert_eq!(
            lane_syscall(&mut dispatcher, &mut memory, 57, [fd as u64, 0, 0, 0, 0, 0]),
            0
        );
        set(&mut memory, 0x4000, "/a/b/c/n0");
        let fd = lane_syscall(
            &mut dispatcher,
            &mut memory,
            56,
            [LINUX_AT_FDCWD, 0x4000, creat, 0o644, 0, 0],
        );
        assert!(fd >= 0);
        assert_eq!(
            lane_syscall(&mut dispatcher, &mut memory, 57, [fd as u64, 0, 0, 0, 0, 0]),
            0
        );
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                35,
                [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]
            ),
            0
        );
        set(&mut memory, 0x4000, "/a/b/c/f0");
        set(&mut memory, 0x4100, "/a/b/d/f0");
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                38,
                [LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4100, 0, 0]
            ),
            0
        );
        // Harness floor: a syscall that touches no host state.
        let floor = measure(&mut dispatcher, &mut memory, &mut |d, m, _| {
            assert!(lane_syscall(d, m, 172, [0; 6]) > 0);
        });

        let open_rdonly = measure(&mut dispatcher, &mut memory, &mut |d, m, i| {
            set(m, 0x4000, &format!("/a/b/c/f{i}"));
            let fd = lane_syscall(d, m, 56, [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]);
            assert!(fd >= 0, "open f{i}: {fd}");
            assert_eq!(lane_syscall(d, m, 57, [fd as u64, 0, 0, 0, 0, 0]), 0);
        });
        let open_creat = measure(&mut dispatcher, &mut memory, &mut |d, m, i| {
            set(m, 0x4000, &format!("/a/b/c/n{i}"));
            let fd = lane_syscall(d, m, 56, [LINUX_AT_FDCWD, 0x4000, creat, 0o644, 0, 0]);
            assert!(fd >= 0, "create n{i}: {fd}");
            assert_eq!(lane_syscall(d, m, 57, [fd as u64, 0, 0, 0, 0, 0]), 0);
        });
        let unlink = measure(&mut dispatcher, &mut memory, &mut |d, m, i| {
            set(m, 0x4000, &format!("/a/b/c/n{i}"));
            assert_eq!(
                lane_syscall(d, m, 35, [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]),
                0
            );
        });
        let rename_same = measure(&mut dispatcher, &mut memory, &mut |d, m, i| {
            set(m, 0x4000, &format!("/a/b/c/f{i}"));
            set(m, 0x4100, &format!("/a/b/c/r{i}"));
            assert_eq!(
                lane_syscall(
                    d,
                    m,
                    38,
                    [LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4100, 0, 0]
                ),
                0
            );
        });
        let rename_cross = measure(&mut dispatcher, &mut memory, &mut |d, m, i| {
            set(m, 0x4000, &format!("/a/b/c/r{i}"));
            set(m, 0x4100, &format!("/a/b/d/r{i}"));
            assert_eq!(
                lane_syscall(
                    d,
                    m,
                    38,
                    [LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4100, 0, 0]
                ),
                0
            );
        });

        // Semantics: every unlink removed its name, every rename moved.
        for i in 1..=N {
            for (path, expect_present) in [
                (format!("/a/b/c/n{i}"), false),
                (format!("/a/b/c/f{i}"), false),
                (format!("/a/b/c/r{i}"), false),
                (format!("/a/b/d/r{i}"), true),
            ] {
                set(&mut memory, 0x4000, &path);
                let fd = lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    56,
                    [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0],
                );
                if expect_present {
                    assert!(fd >= 0, "{path} must exist: {fd}");
                    lane_syscall(&mut dispatcher, &mut memory, 57, [fd as u64, 0, 0, 0, 0, 0]);
                } else {
                    assert_eq!(fd, -i64::from(LINUX_ENOENT.get()), "{path} must be gone");
                }
            }
        }

        let per_op = |total: u64| (total - floor) as f64 / N as f64;
        let report = format!(
            "floor={floor} open_rdonly+close={:.2} open_creat+close={:.2} unlinkat={:.2} \
             renameat_same_dir={:.2} renameat_cross_dir={:.2} (host syscalls per guest op)",
            per_op(open_rdonly),
            per_op(open_creat),
            per_op(unlink),
            per_op(rename_same),
            per_op(rename_cross),
        );
        eprintln!("{report}");
        let debug_open_checks = if cfg!(debug_assertions) { 2 } else { 0 };
        assert_eq!(floor, 0, "{report}");
        assert_eq!(open_rdonly, (4 + debug_open_checks) * N, "{report}");
        assert_eq!(open_creat, (7 + debug_open_checks) * N, "{report}");
        assert_eq!(unlink, 3 * N, "{report}");
        assert_eq!(rename_same, 5 * N, "{report}");
        assert_eq!(rename_cross, 6 * N, "{report}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_guest_openat_1000_files_in_one_dir_host_openat_budget() {
        let (_lower, scratch, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        std::fs::create_dir_all(scratch.path().join("walk")).unwrap();

        for i in 0..1000 {
            std::fs::write(
                scratch.path().join("walk").join(format!("f_{i:04}")),
                b"hello",
            )
            .unwrap();
        }

        carrick_vfs::fs_backend::host::reset_test_host_openat_count();
        for i in 0..1000 {
            let fd = lane_openat(
                &mut dispatcher,
                &mut memory,
                LINUX_AT_FDCWD,
                &format!("/walk/f_{i:04}"),
                LINUX_O_RDONLY | carrick_abi::LINUX_O_NOFOLLOW,
            );
            assert!(fd >= 0, "open failed: {fd}");
        }
        let opens = carrick_vfs::fs_backend::host::test_host_openat_count();
        assert!(
            opens <= 1002,
            "1,000 guest opens issued {opens} host_openat calls (budget <= 1002)"
        );
    }

    /// `kernel.fs.openat-name-resolution`: a warm open/stat of the same name
    /// must not repeat the component walk or probe either filesystem layer.
    /// Heap bytes are measured around the whole dispatcher call, including
    /// guest-path copying and fd installation; they may grow with path bytes,
    /// but not with one allocation per previously resolved component.
    #[cfg(target_os = "macos")]
    #[test]
    fn repeated_openat_newfstatat_name_resolution_budget() {
        let scratch = tempfile::tempdir().unwrap();
        let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
        let mut paths = Vec::new();
        for depth in [2, 6, 12] {
            let mut path = String::new();
            for _ in 0..depth {
                path.push_str("/dir");
            }
            backend.make_dir(&path).unwrap();
            backend
                .set_file_contents(&format!("{path}/leaf"), b"data".to_vec())
                .unwrap();
            paths.push((depth, format!("{path}/leaf")));
        }
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend));
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let mut warm_open_bytes = Vec::new();
        let mut warm_open_allocs = Vec::new();
        let mut warm_stat_bytes = Vec::new();
        let mut warm_stat_allocs = Vec::new();

        for (depth, path) in paths {
            let cache = dispatcher.fs.rootfs_vfs.dentry_cache.clone();
            cache.reset_host_open_count();
            cache.reset_layer_probe_count();
            let cold = lane_openat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, &path, 0);
            assert!(cold >= 0, "cold open {path}: {cold}");
            assert_eq!(
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    57,
                    [cold as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
            let cold_opens = cache.host_open_count();
            let cold_probes = cache.layer_probe_count();
            assert!(
                cold_opens <= depth as u64 + 1,
                "cold open component work exceeded affine budget: depth={depth} opens={cold_opens}"
            );
            assert!(
                cold_probes > 0 && cold_probes <= depth as u64 + 1,
                "cold open component probes exceeded affine budget: depth={depth} probes={cold_probes}"
            );

            cache.reset_host_open_count();
            cache.reset_layer_probe_count();
            let (warm, bytes, allocs) = crate::dispatch::mem::measure_host_heap(|| {
                lane_openat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, &path, 0)
            });
            assert!(warm >= 0, "warm open {path}: {warm}");
            let warm_opens = cache.host_open_count();
            let warm_probes = cache.layer_probe_count();
            assert_eq!(
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    57,
                    [warm as u64, 0, 0, 0, 0, 0]
                ),
                0
            );
            assert_eq!(warm_opens, 1, "depth={depth} cold_opens={cold_opens}");
            assert_eq!(warm_probes, 0, "depth={depth} cold_probes={cold_probes}");

            memory
                .write_bytes(0x4200, format!("{path}\0").as_bytes())
                .unwrap();
            cache.reset_host_open_count();
            cache.reset_layer_probe_count();
            let (stat, stat_bytes, stat_allocs) = crate::dispatch::mem::measure_host_heap(|| {
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    79,
                    [LINUX_AT_FDCWD, 0x4200, 0x7000, 0, 0, 0],
                )
            });
            assert_eq!(stat, 0, "stat {path}");
            assert_eq!(
                cache.host_open_count(),
                0,
                "stat opened host fd at depth={depth}"
            );
            assert_eq!(
                cache.layer_probe_count(),
                0,
                "stat probed a layer at depth={depth}"
            );
            eprintln!(
                "depth={depth} cold_opens={cold_opens} cold_layer_probes={cold_probes} warm_open_heap_bytes={bytes} warm_open_allocs={allocs} warm_stat_heap_bytes={stat_bytes} warm_stat_allocs={stat_allocs}"
            );
            warm_open_bytes.push(bytes);
            warm_open_allocs.push(allocs);
            warm_stat_bytes.push(stat_bytes);
            warm_stat_allocs.push(stat_allocs);
        }
        // The ten added components add 40 input bytes. Cached resolution may
        // copy the complete path a fixed number of times, but it must not
        // allocate once per component or rebuild component-sized state.
        assert!(
            warm_open_bytes[2] <= warm_open_bytes[0] + 32 * 10,
            "warm open heap bytes grew with path depth: {warm_open_bytes:?}"
        );
        assert_eq!(
            warm_open_allocs[2], warm_open_allocs[0],
            "warm open allocations grew with path depth: {warm_open_allocs:?}"
        );
        assert!(
            warm_open_allocs.iter().all(|&calls| calls <= 15),
            "warm open repeated cached-name allocations: {warm_open_allocs:?}"
        );
        assert!(
            warm_stat_bytes[2] <= warm_stat_bytes[0] + 16 * 10,
            "warm stat heap bytes grew with path depth: {warm_stat_bytes:?}"
        );
        assert_eq!(
            warm_stat_allocs[2], warm_stat_allocs[0],
            "warm stat allocations grew with path depth: {warm_stat_allocs:?}"
        );
    }

    /// A directory listing is taken when the guest READS it, not when it opens
    /// it (Linux `getdents64` walks the live dentry tree; `rewinddir` re-reads).
    /// Two consequences the old open-time snapshot got wrong — and one cost:
    /// every `open(O_DIRECTORY)` walk anchor paid a full enumeration (O(n)
    /// stats) whether or not the guest ever listed it, which is what put
    /// `creat05` at 8x the oracle.
    #[cfg(target_os = "macos")]
    #[test]
    fn directory_listing_is_taken_at_read_time_not_open_time() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        // Shadow a lower file so /walk is a MERGED directory that cannot take
        // the trusted lane.
        dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .set_file_contents("/walk/file.txt", b"upper".to_vec())
            .unwrap();
        let dir = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk",
            LINUX_O_DIRECTORY,
        );
        assert!(dir >= 0);
        assert!(!lane_dir_is_trusted(&dispatcher, dir));
        {
            let open_file = dispatcher.open_file(dir as i32).unwrap();
            let open = crate::kernel::FileDescription::inspect(&open_file.description).unwrap();
            let OpenDescription::Directory { listing, .. } = &*open else {
                panic!("expected a directory description");
            };
            assert!(
                matches!(listing, DirListing::Pending),
                "open(O_DIRECTORY) must not enumerate the directory: {listing:?}"
            );
        }

        // Created AFTER the open, BEFORE the first read: visible (Linux).
        dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .set_file_contents("/walk/after-open.txt", b"x".to_vec())
            .unwrap();
        let first = lane_getdents(&mut dispatcher, &mut memory, dir);
        assert!(
            first.iter().any(|(n, _)| n == "after-open.txt"),
            "a child created before the first getdents must be listed: {first:?}"
        );
        assert!(first.iter().any(|(n, _)| n == "file.txt"));

        // Created after the first drain: visible after a rewind (rewinddir).
        dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .set_file_contents("/walk/after-drain.txt", b"y".to_vec())
            .unwrap();
        let again = lane_getdents(&mut dispatcher, &mut memory, dir);
        assert!(again.is_empty(), "a drained directory reads EOF: {again:?}");
        let seek = lane_syscall(
            &mut dispatcher,
            &mut memory,
            62,
            [dir as u64, 0, 0, 0, 0, 0],
        );
        assert_eq!(seek, 0);
        let rewound = lane_getdents(&mut dispatcher, &mut memory, dir);
        assert!(
            rewound.iter().any(|(n, _)| n == "after-drain.txt"),
            "a rewound untrusted directory must re-read: {rewound:?}"
        );
    }

    /// The three lanes that publish a file's identity — `stat(path)`,
    /// `fstat(open(path))` and `getdents64`'s `d_ino` — must agree for an entry
    /// only the immutable cache lower holds.
    ///
    /// The fd lane opens the lower's REAL host file and reports its APFS inode,
    /// and `getdents64` already publishes that same inode, but the path lane
    /// dropped it at the `RootFsMetadata` boundary and hashed the path instead.
    /// GNU coreutils `cp` stats its source through the path AND the fd it opened,
    /// and refuses the copy when the two disagree — `cp: skipping file '…', as it
    /// was replaced while being copied` — which broke LTP `execve02`'s setup with
    /// TBROK the moment the cached lower was enabled for HvPatch.
    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_lower_reports_one_inode_through_stat_fstat_and_getdents() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        for (dir, name) in [("/walk", "file.txt"), ("/walk/sub", "deep.txt")] {
            let full = format!("{dir}/{name}");
            let by_path = dispatcher
                .path_stat_record(
                    &dispatcher.exact_signal_context_for_test(),
                    LINUX_AT_FDCWD,
                    &full,
                    LINUX_AT_SYMLINK_NOFOLLOW,
                )
                .unwrap();

            let fd = lane_openat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, &full, 0);
            assert!(fd >= 0, "open lower-only {full}: {fd}");
            let by_fd = dispatcher.fd_stat_record(fd as i32).unwrap();
            assert_eq!(
                by_path.ino, by_fd.ino,
                "stat({full}).st_ino must equal fstat(open({full})).st_ino"
            );

            let dirfd = lane_openat(
                &mut dispatcher,
                &mut memory,
                LINUX_AT_FDCWD,
                dir,
                LINUX_O_DIRECTORY,
            );
            assert!(dirfd >= 0, "open lower-only dir {dir}: {dirfd}");
            let d_ino = lane_getdents_inos(&mut dispatcher, &mut memory, dirfd)
                .into_iter()
                .find(|(entry, _)| entry == name)
                .unwrap_or_else(|| panic!("{name} missing from getdents64 of {dir}"))
                .1;
            assert_eq!(
                d_ino, by_path.ino,
                "getdents64 d_ino for {full} must equal its stat st_ino"
            );
        }
    }

    /// A lower-only DIRECTORY must satisfy the same identity invariant: Python's
    /// `shutil.rmtree` and Go's `os.SameFile` compare `lstat(dir)` against
    /// `fstat(open(dir))` and refuse to recurse when they differ.
    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_lower_directory_path_stat_matches_its_fd_stat() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        let by_path = dispatcher
            .path_stat_record(
                &dispatcher.exact_signal_context_for_test(),
                LINUX_AT_FDCWD,
                "/walk/sub",
                LINUX_AT_SYMLINK_NOFOLLOW,
            )
            .unwrap();
        let dirfd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk/sub",
            LINUX_O_DIRECTORY,
        );
        assert!(dirfd >= 0, "open lower-only directory: {dirfd}");
        let by_fd = dispatcher.fd_stat_record(dirfd as i32).unwrap();
        assert_eq!(
            by_path.ino, by_fd.ino,
            "lstat(dir).st_ino must equal fstat(open(dir)).st_ino"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn fstat_caches_host_xattrs_and_invalidates_on_mutators() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let fd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/walk/file.txt",
            0,
        );
        assert!(fd >= 0);

        // Initial fstat
        carrick_vfs::fs_backend::reset_host_xattr_read_count();
        let st1 = dispatcher.fd_stat_record(fd as i32).unwrap();
        assert_eq!(st1.mode & 0o7777, 0o4711);
        assert_eq!(st1.uid.raw(), 7);
        assert_eq!(st1.gid.raw(), 9);

        // Repeat fstat: MUST be 0 host xattr reads!
        let reads_before = carrick_vfs::fs_backend::host_xattr_read_count();
        let st2 = dispatcher.fd_stat_record(fd as i32).unwrap();
        let reads_after = carrick_vfs::fs_backend::host_xattr_read_count();
        assert_eq!(
            reads_after, reads_before,
            "repeat fstat must perform 0 host xattr reads"
        );
        assert_eq!(st1, st2);

        // Mutator: fchmod
        const SYS_FCHMOD: u64 = 52;
        let rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            SYS_FCHMOD,
            [fd as u64, 0o644, 0, 0, 0, 0],
        );
        assert_eq!(rc, 0);

        // fstat after mutator: must reflect updated mode AND force a refresh
        carrick_vfs::fs_backend::reset_host_xattr_read_count();
        let st3 = dispatcher.fd_stat_record(fd as i32).unwrap();
        assert_eq!(st3.mode & 0o7777, 0o644);
        assert!(
            carrick_vfs::fs_backend::host_xattr_read_count() > 0,
            "fstat after mutator must refresh"
        );

        // Repeat fstat again: MUST be 0 host xattr reads!
        let reads_before = carrick_vfs::fs_backend::host_xattr_read_count();
        let st4 = dispatcher.fd_stat_record(fd as i32).unwrap();
        let reads_after = carrick_vfs::fs_backend::host_xattr_read_count();
        assert_eq!(
            reads_after, reads_before,
            "repeat fstat must perform 0 host xattr reads"
        );
        assert_eq!(st3, st4);

        // Mutator: fchown
        const SYS_FCHOWN: u64 = 55;
        let rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            SYS_FCHOWN,
            [fd as u64, 42, 84, 0, 0, 0],
        );
        assert_eq!(rc, 0);

        // fstat after fchown: must reflect updated owner AND force a refresh
        carrick_vfs::fs_backend::reset_host_xattr_read_count();
        let st5 = dispatcher.fd_stat_record(fd as i32).unwrap();
        assert_eq!(st5.uid.raw(), 42);
        assert_eq!(st5.gid.raw(), 84);
        assert!(
            carrick_vfs::fs_backend::host_xattr_read_count() > 0,
            "fstat after fchown must refresh"
        );

        // Repeat fstat again: MUST be 0 host xattr reads!
        let reads_before = carrick_vfs::fs_backend::host_xattr_read_count();
        let st6 = dispatcher.fd_stat_record(fd as i32).unwrap();
        let reads_after = carrick_vfs::fs_backend::host_xattr_read_count();
        assert_eq!(
            reads_after, reads_before,
            "repeat fstat must perform 0 host xattr reads"
        );
        assert_eq!(st5, st6);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn deep_tree_lookups_and_negative_opens_via_dentry_cache() {
        let (lower, upper, mut dispatcher) = trusted_lower_lane_fixture();
        let deep_dir = lower.path().join("d1/d2/d3/d4/d5/d6");
        std::fs::create_dir_all(&deep_dir).unwrap();
        std::fs::write(deep_dir.join("leaf.txt"), b"leaf content").unwrap();

        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        // 1. Initial stat and open to warm the dentry cache
        let path = "/d1/d2/d3/d4/d5/d6/leaf.txt";
        let st = dispatcher.fs.rootfs_vfs.dentry_stat(path, false).unwrap();
        assert_eq!(st.size, 12);

        let fd = lane_openat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, path, 0);
        assert!(fd >= 0);

        // 2. Warm cache stat: MUST be <= 1 host syscall (0 openat per component)
        dispatcher
            .fs
            .rootfs_vfs
            .dentry_cache
            .reset_host_open_count();
        let st2 = dispatcher.fs.rootfs_vfs.dentry_stat(path, false).unwrap();
        assert_eq!(st2.size, 12);
        assert_eq!(
            dispatcher.fs.rootfs_vfs.dentry_cache.host_open_count(),
            0,
            "warm stat must take 0 host opens"
        );

        // 3. Warm cache open: MUST take exactly 1 host openat (at the leaf, 0 per component)
        dispatcher
            .fs
            .rootfs_vfs
            .dentry_cache
            .reset_host_open_count();
        let fd2 = lane_openat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, path, 0);
        assert!(fd2 >= 0);
        assert_eq!(
            dispatcher.fs.rootfs_vfs.dentry_cache.host_open_count(),
            1,
            "warm open of existing file must take exactly 1 host openat (the leaf)"
        );

        // 4. Relative open on warm cache: MUST take exactly 1 host openat (the leaf)
        dispatcher
            .fs
            .rootfs_vfs
            .dentry_cache
            .reset_host_open_count();
        let rel_path = "d1/d2/d3/d4/d5/d6/leaf.txt";
        let fd3 = lane_openat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, rel_path, 0);
        assert!(fd3 >= 0);
        assert_eq!(
            dispatcher.fs.rootfs_vfs.dentry_cache.host_open_count(),
            1,
            "relative open on warm cache must take exactly 1 host openat (the leaf)"
        );

        // 5. Negative lookup: open non-existent file under 6-deep dir
        let missing_path = "/d1/d2/d3/d4/d5/d6/missing.txt";
        let missing_fd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            missing_path,
            0,
        );
        assert_eq!(missing_fd, -(crate::linux_abi::LINUX_ENOENT.get() as i64));

        // Repeat negative open: MUST be cached and take 0 host opens
        dispatcher
            .fs
            .rootfs_vfs
            .dentry_cache
            .reset_host_open_count();
        let missing_fd2 = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            missing_path,
            0,
        );
        assert_eq!(missing_fd2, -(crate::linux_abi::LINUX_ENOENT.get() as i64));
        assert_eq!(
            dispatcher.fs.rootfs_vfs.dentry_cache.host_open_count(),
            0,
            "cached negative open must take 0 host opens"
        );

        // 6. Invalidation by create: create the missing file in upper
        let upper_deep = upper.path().join("d1/d2/d3/d4/d5/d6");
        std::fs::create_dir_all(&upper_deep).unwrap();
        std::fs::write(upper_deep.join("missing.txt"), b"now created").unwrap();
        // Notify VFS mutator of creation (as open(O_CREAT) or mknod does)
        dispatcher
            .fs
            .rootfs_vfs
            .dentry_cache
            .entry_created(missing_path, None);

        // Opening newly created file must now succeed!
        let created_fd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            missing_path,
            0,
        );
        assert!(created_fd >= 0, "open after create must succeed");
    }

    /// A lower-only file's `st_mtime`/`st_nlink` must come from the real host
    /// inode too. The path lane reported `mtime=0`/`nlink=1` for every untouched
    /// image file, so `make`-style newer-than comparisons saw the epoch.
    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_lower_path_stat_reports_real_mtime_and_nlink() {
        let (lower, _upper, dispatcher) = trusted_lower_lane_fixture();
        let host = std::fs::metadata(lower.path().join("walk/sub/deep.txt")).unwrap();

        let record = dispatcher
            .path_stat_record(
                &dispatcher.exact_signal_context_for_test(),
                LINUX_AT_FDCWD,
                "/walk/sub/deep.txt",
                LINUX_AT_SYMLINK_NOFOLLOW,
            )
            .unwrap();

        use std::os::unix::fs::MetadataExt as _;
        assert_eq!(
            record.mtime.0,
            host.mtime(),
            "an untouched lower file must not report the epoch as its mtime"
        );
        assert_eq!(record.nlink, host.nlink() as u32);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn absolute_readonly_open_can_install_an_upper_absent_lower_file_directly() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut reservation = dispatcher.reserve_slot_at_or_above(0).ok();
        let outcome = dispatcher
            .try_immutable_lower_absolute_open(
                LINUX_AT_FDCWD,
                "/walk/file.txt",
                LINUX_O_RDONLY,
                &mut reservation,
            )
            .expect("eligible absolute lower open should take the direct lane");
        let DispatchOutcome::Returned { value: fd } = outcome else {
            panic!("unexpected direct-open outcome: {outcome:?}");
        };

        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let n = lane_syscall(
            &mut dispatcher,
            &mut memory,
            63,
            [fd as u64, 0x9000, 64, 0, 0, 0],
        );
        assert_eq!(n, 10);
        assert_eq!(memory.read_bytes(0x9000, 10).unwrap(), b"lower file");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn absolute_lower_fast_open_refuses_nofollow_symlink_semantics() {
        let (_lower, _upper, dispatcher) = trusted_lower_lane_fixture();
        let mut reservation = dispatcher.reserve_slot_at_or_above(0).ok();
        assert!(
            dispatcher
                .try_immutable_lower_absolute_open(
                    LINUX_AT_FDCWD,
                    "/walk/link",
                    LINUX_O_RDONLY | LinuxOpenFlags::NOFOLLOW.bits(),
                    &mut reservation,
                )
                .is_none(),
            "O_NOFOLLOW must reach the layered lstat path and return ELOOP"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tty0_two_opens_share_termios_and_winsize() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        // Open /dev/tty0 twice
        let fd1 = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/dev/tty0",
            LINUX_O_RDWR,
        );
        assert!(fd1 >= 0, "first open of /dev/tty0 should succeed: {fd1}");

        let fd2 = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/dev/tty0",
            LINUX_O_RDWR,
        );
        assert!(fd2 >= 0, "second open of /dev/tty0 should succeed: {fd2}");
        assert_ne!(fd1, fd2, "independent opens should yield different fds");

        // Check fstat reports character device with major 4 minor 0
        let stat_buf = [0u8; core::mem::size_of::<carrick_abi::LinuxStat>()];
        memory.write_bytes(0x5000, &stat_buf).unwrap();
        let fstat_rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            80, // fstat
            [fd1 as u64, 0x5000, 0, 0, 0, 0],
        );
        assert_eq!(fstat_rc, 0);
        let stat = carrick_abi::LinuxStat::read_from_bytes(
            &memory.read_bytes(0x5000, stat_buf.len()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            stat.st_mode & carrick_abi::LINUX_S_IFMT,
            carrick_abi::LINUX_S_IFCHR
        );
        let rdev = stat.st_rdev;
        assert_eq!(rdev, 4 << 8);

        // Write a customized termios struct to memory at 0x6000
        let mut custom = carrick_abi::LinuxTermios::default_cooked();
        custom.c_iflag = 0x1234_5678;
        custom.c_oflag = 0x8765_4321;
        let custom_bytes = zerocopy::IntoBytes::as_bytes(&custom);
        memory.write_bytes(0x6000, custom_bytes).unwrap();

        // TCSETS via fd1
        let set_rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            29, // ioctl
            [fd1 as u64, carrick_abi::LINUX_TCSETS, 0x6000, 0, 0, 0],
        );
        assert_eq!(set_rc, 0, "TCSETS via fd1 should return 0");

        // TCGETS via fd2 into 0x7000
        let get_rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            29, // ioctl
            [fd2 as u64, carrick_abi::LINUX_TCGETS, 0x7000, 0, 0, 0],
        );
        assert_eq!(get_rc, 0, "TCGETS via fd2 should return 0");

        let read_termios = carrick_abi::LinuxTermios::read_from_bytes(
            &memory
                .read_bytes(0x7000, core::mem::size_of::<carrick_abi::LinuxTermios>())
                .unwrap(),
        )
        .unwrap();
        let (iflag, oflag) = (read_termios.c_iflag, read_termios.c_oflag);
        assert_eq!(iflag, 0x1234_5678, "fd2 should observe termios set by fd1");
        assert_eq!(oflag, 0x8765_4321, "fd2 should observe termios set by fd1");

        // TIOCSWINSZ via fd1 into 0x8000
        let mut custom_ws = carrick_abi::LinuxWinsize::terminal_80x24();
        custom_ws.ws_row = 50;
        custom_ws.ws_col = 132;
        let ws_bytes = zerocopy::IntoBytes::as_bytes(&custom_ws);
        memory.write_bytes(0x8000, ws_bytes).unwrap();

        let set_ws_rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            29, // ioctl
            [fd1 as u64, carrick_abi::LINUX_TIOCSWINSZ, 0x8000, 0, 0, 0],
        );
        assert_eq!(set_ws_rc, 0, "TIOCSWINSZ via fd1 should return 0");

        // TIOCGWINSZ via fd2 into 0x9000
        let get_ws_rc = lane_syscall(
            &mut dispatcher,
            &mut memory,
            29, // ioctl
            [fd2 as u64, carrick_abi::LINUX_TIOCGWINSZ, 0x9000, 0, 0, 0],
        );
        assert_eq!(get_ws_rc, 0, "TIOCGWINSZ via fd2 should return 0");

        let read_ws = carrick_abi::LinuxWinsize::read_from_bytes(
            &memory
                .read_bytes(0x9000, core::mem::size_of::<carrick_abi::LinuxWinsize>())
                .unwrap(),
        )
        .unwrap();
        let (ws_row, ws_col) = (read_ws.ws_row, read_ws.ws_col);
        assert_eq!(ws_row, 50, "fd2 should observe winsize set by fd1");
        assert_eq!(ws_col, 132, "fd2 should observe winsize set by fd1");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tty0_tcflsh_accepts_linux_selectors_and_rejects_invalid() {
        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

        let fd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/dev/tty0",
            LINUX_O_RDWR,
        );
        assert!(fd >= 0, "open of /dev/tty0 should succeed: {fd}");

        for selector in [
            carrick_abi::LINUX_TCIFLUSH,
            carrick_abi::LINUX_TCOFLUSH,
            carrick_abi::LINUX_TCIOFLUSH,
        ] {
            let rc = lane_syscall(
                &mut dispatcher,
                &mut memory,
                29, // ioctl
                [fd as u64, carrick_abi::LINUX_TCFLSH, selector, 0, 0, 0],
            );
            assert_eq!(
                rc, 0,
                "TCFLSH on /dev/tty0 with selector {selector} should return 0"
            );
        }

        for invalid_selector in [3, u64::MAX] {
            let rc = lane_syscall(
                &mut dispatcher,
                &mut memory,
                29, // ioctl
                [
                    fd as u64,
                    carrick_abi::LINUX_TCFLSH,
                    invalid_selector,
                    0,
                    0,
                    0,
                ],
            );
            assert_eq!(
                rc,
                -i64::from(carrick_abi::LINUX_EINVAL.get()),
                "TCFLSH on /dev/tty0 with invalid selector {invalid_selector} should return -EINVAL"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tty0_legacy_termio_set_variants_round_trip() {
        use zerocopy::IntoBytes as _;

        let (_lower, _upper, mut dispatcher) = trusted_lower_lane_fixture();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
        let fd = lane_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/dev/tty0",
            LINUX_O_RDWR,
        );
        assert!(fd >= 0, "open of /dev/tty0 should succeed: {fd}");

        for (index, request) in [
            carrick_abi::LINUX_TCSETA,
            carrick_abi::LINUX_TCSETAW,
            carrick_abi::LINUX_TCSETAF,
        ]
        .into_iter()
        .enumerate()
        {
            let expected = carrick_abi::LinuxTermio {
                c_iflag: 0x1200 | index as u16,
                c_oflag: 0x2300 | index as u16,
                c_cflag: 0x3400 | index as u16,
                c_lflag: 0x4500 | index as u16,
                c_line: index as u8,
                c_cc: [0x11 + index as u8; 8],
            };
            memory
                .write_bytes(0x6000, expected.as_bytes())
                .expect("write legacy termio input");
            assert_eq!(
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    29,
                    [fd as u64, request, 0x6000, 0, 0, 0],
                ),
                0,
                "legacy termio set request {request:#x} should succeed"
            );
            assert_eq!(
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    29,
                    [fd as u64, carrick_abi::LINUX_TCGETA, 0x7000, 0, 0, 0],
                ),
                0
            );
            let actual = memory
                .read_bytes(0x7000, carrick_abi::LINUX_TERMIO_SIZE)
                .expect("read legacy termio output");
            assert_eq!(&actual[..expected.as_bytes().len()], expected.as_bytes());
        }
    }

    #[test]
    fn serial_host_pipe_create_out_of_range_wait_key_is_fatal() {
        use super::SpliceTestRig;
        const CHILD: &str = "CARRICK_TEST_IPC_WAIT_KEY_INVARIANT";
        if std::env::var_os(CHILD).is_some() {
            // SAFETY: aligned zeroed storage is the scheduler's empty state.
            let zone = unsafe {
                let ptr = std::alloc::alloc_zeroed(std::alloc::Layout::new::<
                    carrick_el1_abi::ZoneTables,
                >());
                assert!(!ptr.is_null());
                Box::leak(Box::from_raw(ptr.cast::<carrick_el1_abi::ZoneTables>()))
            };
            crate::el1_zone::with_test_zone(zone, || {
                let mut h = SpliceTestRig::new(4096);
                crate::el1_ipc::inject_object_wait_key_out_of_range_once();
                h.run(SpliceTestRig::SYS_PIPE2, [0x4000, 0, 0, 0, 0, 0]);
            });
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "dispatch::fs::tests::serial_host::serial_host_pipe_create_out_of_range_wait_key_is_fatal",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(output.status.signal(), Some(libc::SIGABRT));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("admitted object has no readiness wait key")
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn dentry_fast_open_preserves_nofollow_after_following_stat() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    // Warm the follow cache, then request the distinct no-follow contract.
    dispatcher.layered_metadata("/walk/link").unwrap();
    let result = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk/link",
        LINUX_O_RDONLY | LinuxOpenFlags::NOFOLLOW.bits(),
    );
    assert_eq!(result, -i64::from(crate::linux_abi::LINUX_ELOOP.get()));
}

#[cfg(target_os = "macos")]
#[test]
fn trusted_dirfd_lane_falls_back_for_special_shapes() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    let root = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk",
        LINUX_O_DIRECTORY,
    );
    assert!(lane_dir_is_trusted(&dispatcher, root));

    // Multi-component and ".." names take (and succeed via) the full path.
    let multi = lane_openat(&mut dispatcher, &mut memory, root as u64, "sub/deep.txt", 0);
    assert!(multi >= 0, "multi-component openat: {multi}");
    let up = lane_openat(
        &mut dispatcher,
        &mut memory,
        root as u64,
        "..",
        LINUX_O_DIRECTORY,
    );
    assert!(up >= 0, "dotdot openat: {up}");

    // A symlink child falls back and is FOLLOWED (the lane would ELOOP).
    let via_link = lane_openat(&mut dispatcher, &mut memory, root as u64, "link", 0);
    assert!(via_link >= 0, "symlink-child openat: {via_link}");
    let n = lane_syscall(
        &mut dispatcher,
        &mut memory,
        63,
        [via_link as u64, 0x9000, 64, 0, 0, 0],
    );
    assert_eq!(n, 10);
    assert_eq!(memory.read_bytes(0x9000, 10).unwrap(), b"hello lane");

    // O_CREAT falls back and actually creates.
    let created = lane_openat(
        &mut dispatcher,
        &mut memory,
        root as u64,
        "made.txt",
        LINUX_O_CREAT | LINUX_O_WRONLY,
    );
    assert!(created >= 0, "O_CREAT openat: {created}");
    assert!(dispatcher.layered_metadata("/walk/made.txt").is_ok());

    // A FIFO child must route to the non-blocking FIFO machinery — a
    // HostPipe, never a HostFile, and never a blocking open.
    let fifo = lane_openat(
        &mut dispatcher,
        &mut memory,
        root as u64,
        "fifo",
        LINUX_O_RDWR,
    );
    assert!(fifo >= 0, "fifo openat: {fifo}");
    {
        let open_file = dispatcher.open_file(fifo as i32).unwrap();
        let open = crate::kernel::FileDescription::inspect(&open_file.description)
            .expect("open description");
        assert!(
            matches!(&*open, OpenDescription::HostPipe { .. }),
            "FIFO child must be a HostPipe, got {open:?}"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn trusted_dirfd_stat_matches_slow_path() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    // A carrick mode xattr (setuid bits) + owner xattrs must merge into
    // the fast-lane record exactly as the slow path merges them.
    dispatcher
        .fs
        .rootfs_vfs
        .overlay
        .set_mode("/walk/file.txt", 0o4711)
        .unwrap();
    dispatcher
        .fs
        .rootfs_vfs
        .overlay
        .set_owner(
            "/walk/file.txt",
            Some(carrick_abi::NsUid::new(7)),
            Some(carrick_abi::NsGid::new(9)),
        )
        .unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    let root = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk",
        LINUX_O_DIRECTORY,
    );
    assert!(lane_dir_is_trusted(&dispatcher, root));

    // A mknod device MARKER: the mode xattr carries the S_IFCHR type bits
    // verbatim and the rdev xattr the raw dev_t — the fast lane must
    // recover both through `stat_record_with_device` like the slow path.
    dispatcher
        .fs
        .rootfs_vfs
        .overlay
        .create_device("/walk/dev0", LINUX_S_IFCHR | 0o600, 0x0103)
        .unwrap();

    let errno = |result: Result<StatRecord, DispatchError>| {
        result.map_err(|error| match error {
            DispatchError::Errno(errno) => errno,
            other => panic!("stat must answer with an errno, got {other:?}"),
        })
    };
    for name in ["file.txt", "sub", "link", "fifo", "dev0"] {
        let fast = dispatcher.path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            root as u64,
            name,
            LINUX_AT_SYMLINK_NOFOLLOW,
        );
        let slow = dispatcher.path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            LINUX_AT_FDCWD,
            &format!("/walk/{name}"),
            LINUX_AT_SYMLINK_NOFOLLOW,
        );
        assert_eq!(
            errno(fast),
            errno(slow),
            "fast/slow stat divergence for {name:?}"
        );
    }
    let dev = dispatcher
        .path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            root as u64,
            "dev0",
            LINUX_AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert_eq!(dev.mode & LINUX_S_IFMT, LINUX_S_IFCHR);
    assert_eq!(dev.rdev, 0x0103);
    // Missing child: authoritative ENOENT, identical to the slow path.
    assert_eq!(
        errno(dispatcher.path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            root as u64,
            "gone",
            0
        )),
        Err(LINUX_ENOENT)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn trusted_getdents_streams_layered_identical_entries() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    let root = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk",
        LINUX_O_DIRECTORY,
    );
    assert!(lane_dir_is_trusted(&dispatcher, root));
    // Streaming preconditions hold on this fixture (a real FIFO is not
    // interference; the sidecar is name-filtered by the stream itself).
    assert!(
        !dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .dir_has_overlay_interference("/walk")
    );

    let mut streamed = lane_getdents(&mut dispatcher, &mut memory, root);
    assert_eq!(streamed.first().map(|(n, _)| n.as_str()), Some("."));
    assert_eq!(streamed.get(1).map(|(n, _)| n.as_str()), Some(".."));
    streamed.retain(|(n, _)| n != "." && n != "..");
    streamed.sort();

    let mut layered: Vec<(String, u8)> = carrick_vfs::overlay::layered_directory_entries(
        dispatcher.fs.rootfs_vfs.overlay.as_ref(),
        None,
        "/walk",
    )
    .unwrap()
    .into_iter()
    .map(|e| (e.name, linux_dirent_type(e.metadata.kind)))
    .collect();
    layered.sort();

    assert_eq!(streamed, layered);
    assert!(
        !streamed.iter().any(|(n, _)| n.starts_with(".carrick-")),
        "sidecar names must never reach the guest: {streamed:?}"
    );
    assert!(
        streamed
            .iter()
            .any(|(n, t)| n == "fifo" && *t == linux_dirent_type(RootFsEntryKind::Fifo)),
        "FIFO child must stream as DT_FIFO without being opened"
    );
    assert!(
        streamed
            .iter()
            .any(|(n, t)| n == "link" && *t == linux_dirent_type(RootFsEntryKind::Symlink))
    );
    assert!(
        streamed
            .iter()
            .any(|(n, t)| n == "sub" && *t == linux_dirent_type(RootFsEntryKind::Directory))
    );

    // Rewind refreshes: a child created AFTER the first drain appears on
    // the re-read (Linux rewinddir semantics).
    dispatcher
        .fs
        .rootfs_vfs
        .overlay
        .set_file_contents("/walk/late.txt", b"x".to_vec())
        .unwrap();
    let seek = lane_syscall(
        &mut dispatcher,
        &mut memory,
        62,
        [root as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(seek, 0);
    let refreshed = lane_getdents(&mut dispatcher, &mut memory, root);
    assert!(
        refreshed.iter().any(|(n, _)| n == "late.txt"),
        "rewound trusted getdents must take a fresh snapshot: {refreshed:?}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn socket_marker_disables_streaming_and_keeps_layered_parity() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    // A bound AF_UNIX socket node is a MARKER regular file whose guest
    // TYPE lives in an xattr; its presence must disable streaming (fail
    // closed to the layered path) so getdents can never diverge from the
    // layered truth.
    dispatcher
        .fs
        .rootfs_vfs
        .overlay
        .create_socket("/walk/sock", 0o755)
        .unwrap();
    assert!(
        dispatcher
            .fs
            .rootfs_vfs
            .overlay
            .dir_has_overlay_interference("/walk")
    );
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    let root = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk",
        LINUX_O_DIRECTORY,
    );
    assert!(lane_dir_is_trusted(&dispatcher, root));
    // getdents through the trusted fd equals the layered merge exactly.
    // (Note the HOST layered path itself reports a socket MARKER as
    // DT_REG — child_names cannot classify markers without a per-child
    // open; stat is where S_IFSOCK is recovered. The lane preserves that
    // behavior bit-for-bit.)
    let mut entries = lane_getdents(&mut dispatcher, &mut memory, root);
    entries.retain(|(n, _)| n != "." && n != "..");
    entries.sort();
    let mut layered: Vec<(String, u8)> = carrick_vfs::overlay::layered_directory_entries(
        dispatcher.fs.rootfs_vfs.overlay.as_ref(),
        None,
        "/walk",
    )
    .unwrap()
    .into_iter()
    .map(|e| (e.name, linux_dirent_type(e.metadata.kind)))
    .collect();
    layered.sort();
    assert_eq!(entries, layered);
    assert!(entries.iter().any(|(n, _)| n == "sock"));

    // The fast STAT lane recovers S_IFSOCK from the marker xattr exactly
    // like the slow path.
    let fast = dispatcher
        .path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            root as u64,
            "sock",
            LINUX_AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert_eq!(fast.mode & LINUX_S_IFMT, LINUX_S_IFSOCK);
    let slow = dispatcher
        .path_stat_record(
            &dispatcher.exact_signal_context_for_test(),
            LINUX_AT_FDCWD,
            "/walk/sock",
            LINUX_AT_SYMLINK_NOFOLLOW,
        )
        .unwrap();
    assert_eq!(fast, slow);
}

#[test]
fn fd_allocator_cursor_reuses_closed_hole_then_advances() {
    let mut dispatcher = SyscallDispatcher::new();
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let base_fd = dispatcher
        .install_fd_at_or_above(3, test_directory_open_file("/base"))
        .unwrap();
    assert_eq!(base_fd, 3);

    for expected in 4..36 {
        assert_eq!(
            dispatcher
                .dispatch(
                    &dispatcher.capture_one_task_context().unwrap(),
                    SyscallRequest::new(23, SyscallArgs::from([base_fd as u64, 0, 0, 0, 0, 0])),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: expected }
        );
    }

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(57, SyscallArgs::from([10, 0, 0, 0, 0, 0])),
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
                SyscallRequest::new(23, SyscallArgs::from([base_fd as u64, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 10 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(23, SyscallArgs::from([base_fd as u64, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 36 }
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

fn sigpoll_fd(info: carrick_abi::LinuxSiginfo) -> i32 {
    i32::from_le_bytes(info._pad[0..4].try_into().unwrap())
}

fn take_process_sigpoll_fd(context: &crate::kernel::KernelContext, signum: i32) -> i32 {
    let pending = context
        .shared()
        .pending_signals()
        .take_lowest_in(carrick_abi::SigSet::EMPTY.with(signum))
        .expect("process-directed dnotify signal");
    sigpoll_fd(pending.siginfo.expect("dnotify siginfo"))
}

#[test]
fn dnotify_child_attrib_queues_parent_before_child() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    let tid = context.thread().registry_id();
    let signum = 34;

    let parent_fd = dispatcher
        .install_fd_at_or_above(3, test_directory_open_file("/watched"))
        .unwrap();
    let child_fd = dispatcher
        .install_fd_at_or_above(3, test_directory_open_file("/watched/child"))
        .unwrap();
    dispatcher
        .open_file(parent_fd)
        .unwrap()
        .description
        .common()
        .set_async_sig(signum);
    dispatcher
        .open_file(child_fd)
        .unwrap()
        .description
        .common()
        .set_async_sig(signum);

    dispatcher
        .dnotify_register(
            &context,
            parent_fd,
            LinuxDnotifyMask::ATTRIB | LinuxDnotifyMask::MULTISHOT,
            tid,
        )
        .unwrap();
    dispatcher
        .dnotify_register(
            &context,
            child_fd,
            LinuxDnotifyMask::ATTRIB | LinuxDnotifyMask::MULTISHOT,
            tid,
        )
        .unwrap();

    dispatcher.dnotify_attrib(
        &dispatcher.exact_signal_context_for_test(),
        "/watched/child",
    );

    assert_eq!(take_process_sigpoll_fd(&context, signum), parent_fd);
    assert_eq!(take_process_sigpoll_fd(&context, signum), child_fd);
}

#[test]
fn dnotify_child_attrib_matches_macos_private_tmp_alias() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.exact_signal_context_for_test();
    let tid = context.thread().registry_id();
    let signum = 34;

    let parent_fd = dispatcher
        .install_fd_at_or_above(3, test_directory_open_file("/private/tmp/watched"))
        .unwrap();
    dispatcher
        .open_file(parent_fd)
        .unwrap()
        .description
        .common()
        .set_async_sig(signum);

    dispatcher
        .dnotify_register(
            &context,
            parent_fd,
            LinuxDnotifyMask::ATTRIB | LinuxDnotifyMask::MULTISHOT,
            tid,
        )
        .unwrap();

    dispatcher.dnotify_attrib(
        &dispatcher.exact_signal_context_for_test(),
        "/tmp/watched/child",
    );

    assert_eq!(take_process_sigpoll_fd(&context, signum), parent_fd);
}

/// A duplicate of the run's stdin (`dup(0)`) is left blocking when it is made,
/// because it shares stdin's open file description. Every reader of it must
/// still leave an empty stdin to a readiness wait: a host `read(2)` that
/// blocks holds the executor, and no other guest thread of a one-seat carrier
/// runs until input arrives.
#[test]
fn a_read_of_an_empty_duplicated_stdin_waits_for_readiness() {
    const BUFFER: u64 = 0x1100;
    const IOVEC: u64 = 0x1200;
    let stdin_dup = |host_fd: i32| {
        OpenFile::from_open_description_with_status_flags(
            Arc::new(RwLock::new(OpenDescription::HostPipe {
                host_fd: HostFdRef::new(host_fd),
                is_read_end: true,
                pipe_id: 44,
                base: OpenDescriptionBase::new(0),
                pty: None,
                bidirectional: false,
                write_kind: HostWriteKind::PipeLike,
                stdio_stream: Some(0),
            })),
            LINUX_O_RDONLY,
            0,
        )
    };
    for (call, number, target) in [("read", 63, BUFFER), ("readv", 65, IOVEC)] {
        let mut host_fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(host_fds.as_mut_ptr()) }, 0);
        let [host_read, host_write] = host_fds;
        let mut dispatcher = SyscallDispatcher::new();
        let fd = dispatcher
            .install_fd_at_or_above(3, stdin_dup(host_read))
            .expect("install the duplicated stdin");
        let reporter = CompatReporter::default();
        let mut memory = LinearMemory::new(0x1000, vec![0; 0x1000]);
        memory
            .write_bytes(IOVEC, &[BUFFER.to_le_bytes(), 1u64.to_le_bytes()].concat())
            .unwrap();
        let args = [fd as u64, target, 1, 0, 0, 0];
        let mut read = || {
            dispatcher
                .dispatch(
                    &dispatcher.capture_one_task_context().unwrap(),
                    SyscallRequest::new(number, SyscallArgs::from(args)),
                    &mut memory,
                    &reporter,
                )
                .expect("dispatch the read")
        };

        // With a byte there no read can block, and it shows whether the next
        // one would.
        assert_eq!(
            unsafe { libc::write(host_write, b"R".as_ptr().cast(), 1) },
            1
        );
        assert_eq!(read(), DispatchOutcome::Returned { value: 1 });
        let flags = unsafe { libc::fcntl(host_read, libc::F_GETFL) };
        assert_ne!(
            flags & libc::O_NONBLOCK,
            0,
            "{call} of an empty stdin would block in the host"
        );
        let empty = read();
        assert!(
            matches!(empty, DispatchOutcome::WaitOnFds { .. }),
            "{call} of an empty stdin must wait for readiness, got {empty:?}"
        );
        unsafe { libc::close(host_write) };
    }
}

#[test]
fn staged_splice_pipe_bytes_preserve_fifo_order() {
    let mut host_fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(host_fds.as_mut_ptr()) }, 0);

    let dispatcher = SyscallDispatcher::new();
    let read_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[0]),
            is_read_end: true,
            pipe_id: 42,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_RDONLY,
        0,
    );
    let write_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[1]),
            is_read_end: false,
            pipe_id: 42,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_WRONLY,
        0,
    );
    let (read_fd, _write_fd) = dispatcher
        .install_fd_pair_at_or_above(3, read_open, write_open)
        .expect("install host pipe pair");
    let host_read = dispatcher
        .host_pipe_read_fd(read_fd)
        .expect("host pipe read fd");

    dispatcher.stage_splice_pipe_bytes_owned(read_fd, b"abc".to_vec());
    dispatcher.stage_splice_pipe_bytes_owned(read_fd, b"def".to_vec());

    let bytes = dispatcher
        .take_splice_pipe_bytes(read_fd, host_read, None, 6, false)
        .expect("take staged bytes")
        .expect("staged bytes are available without waiting");
    assert_eq!(bytes, b"abcdef");
}

#[test]
fn staged_splice_pipe_bytes_are_visible_to_read() {
    let mut host_fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(host_fds.as_mut_ptr()) }, 0);
    for host_fd in host_fds {
        assert_ne!(
            unsafe { libc::fcntl(host_fd, libc::F_SETFL, libc::O_NONBLOCK) },
            -1
        );
    }

    let mut dispatcher = SyscallDispatcher::new();
    let read_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[0]),
            is_read_end: true,
            pipe_id: 43,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_RDONLY,
        0,
    );
    let write_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[1]),
            is_read_end: false,
            pipe_id: 43,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_WRONLY,
        0,
    );
    let (read_fd, _write_fd) = dispatcher
        .install_fd_pair_at_or_above(3, read_open, write_open)
        .expect("install host pipe pair");

    dispatcher.stage_splice_pipe_bytes_owned(read_fd, b"AAAABBBB".to_vec());
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x1000]);
    let outcome = dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(63, SyscallArgs::from([read_fd as u64, 0x1000, 4, 0, 0, 0])),
            &mut memory,
            &reporter,
        )
        .expect("read dispatch");

    assert_eq!(outcome, DispatchOutcome::Returned { value: 4 });
    assert_eq!(memory.read_bytes(0x1000, 4).unwrap(), b"AAAA");
    assert_eq!(dispatcher.staged_splice_pipe_bytes(read_fd), 4);
}

#[test]
fn staged_splice_bytes_on_shared_description_survives_draining_table() {
    let mut host_fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(host_fds.as_mut_ptr()) }, 0);
    for host_fd in host_fds {
        assert_ne!(
            unsafe { libc::fcntl(host_fd, libc::F_SETFL, libc::O_NONBLOCK) },
            -1
        );
    }

    let dispatcher = SyscallDispatcher::new();
    let read_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[0]),
            is_read_end: true,
            pipe_id: 44,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_RDONLY,
        0,
    );
    let write_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[1]),
            is_read_end: false,
            pipe_id: 44,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_WRONLY,
        0,
    );
    let (read_fd, _write_fd) = dispatcher
        .install_fd_pair_at_or_above(3, read_open, write_open)
        .expect("install host pipe pair");

    let desc = dispatcher.open_file(read_fd).unwrap().description;

    let ids = crate::kernel::ObjectIdRegistry::new();
    let child_table = Arc::new(crate::kernel::FileTable::new(
        ids.file_table_id().expect("child table id"),
    ));
    child_table.install(
        crate::kernel::FileSlotNumber::for_open_fd(3).expect("fd"),
        dispatcher.open_file(read_fd).unwrap().description,
        false,
    );

    child_table.drain_functional_refs();

    crate::dispatch::resources::with_dirty_retiring_resources_for_executor_test(
        Arc::clone(&child_table),
        || {
            dispatcher.stage_splice_bytes_for_description(&desc, b"rescued".to_vec());
        },
    );

    let host_read = dispatcher.host_pipe_read_fd(read_fd).expect("host read fd");
    let bytes = dispatcher
        .take_splice_pipe_bytes(read_fd, host_read, None, 7, false)
        .expect("take staged bytes")
        .expect("staged bytes available");
    assert_eq!(bytes, b"rescued");
}

/// `splice(2)` from a host-backed file into a pipe must BOTH advance the
/// source's kernel offset when `off_in` is NULL AND return a SHORT count
/// bounded by the destination pipe. `write(2)` may block until every byte
/// lands; `splice(2)` may not — and coreutils `cat` drains its bounce pipe
/// only AFTER the splice returns, so a "deliver it all" splice deadlocks a
/// single-threaded guest, while a non-advancing offset re-sends byte 0
/// forever. Both shapes hung `cat` on `ubuntu:latest` (uutils).
#[test]
fn splice_host_file_to_pipe_returns_short_and_advances_offset() {
    let mut path = std::env::temp_dir();
    path.push(format!("carrick-splice-loop-{}", std::process::id()));
    // Larger than any pipe buffer, so one splice CANNOT move it all.
    let contents = vec![0xa5u8; 512 * 1024];
    std::fs::write(&path, &contents).expect("write splice source");

    let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    let host_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY) };
    assert!(host_fd >= 0, "open splice source");

    let dispatcher = SyscallDispatcher::new();
    let source = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostFile {
            host_fd: HostFdRef::new(host_fd),
            metadata: RootFsMetadata {
                path: path.clone(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: contents.len(),
            },
            base: OpenDescriptionBase::new(0),
            writable: false,
        })),
        LINUX_O_RDONLY,
        0,
    );
    let in_fd = dispatcher
        .install_fd_at_or_above(3, source)
        .expect("install splice source fd");

    let mut host_pipe = [-1; 2];
    assert_eq!(unsafe { libc::pipe(host_pipe.as_mut_ptr()) }, 0);
    let read_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_pipe[0]),
            is_read_end: true,
            pipe_id: 4242,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_RDONLY,
        0,
    );
    let write_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_pipe[1]),
            is_read_end: false,
            pipe_id: 4242,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_WRONLY,
        0,
    );
    let (_read_fd, write_fd) = dispatcher
        .install_fd_pair_at_or_above(4, read_open, write_open)
        .expect("install host pipe pair");

    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x1000]);
    let outcome = dispatcher
        .dispatch_normalized(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(
                76,
                SyscallArgs::from([
                    in_fd as u64,
                    0,
                    write_fd as u64,
                    0,
                    contents.len() as u64,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
            None,
        )
        .expect("splice is a claimed syscall")
        .expect("splice must not be a fatal DispatchError");

    let DispatchOutcome::Returned { value } = outcome else {
        let _ = std::fs::remove_file(&path);
        panic!(
            "splice into a pipe must return a count, got {outcome:?}: a \
                 write(2)-style transfer that parks until every byte lands \
                 deadlocks a single-threaded guest"
        );
    };
    let moved = usize::try_from(value).expect("non-negative splice count");
    assert!(moved > 0, "splice moved nothing");
    assert!(
        moved < contents.len(),
        "expected a SHORT transfer bounded by the pipe, moved all {moved}"
    );

    // `off_in` was NULL, so the source's kernel offset must have advanced by
    // exactly what moved; otherwise the next iteration re-reads byte 0.
    let pos = unsafe { libc::lseek(host_fd, 0, libc::SEEK_CUR) };
    assert_eq!(
        pos, moved as i64,
        "a NULL off_in splice must advance the source offset"
    );

    let _ = std::fs::remove_file(&path);
}

/// Linux exposes splice-write support on the null and zero character devices:
/// a readable pipe may be drained directly into either writable device. LTP
/// splice09 exercises both paths; rejecting the synthetic descriptions before
/// the write route returns EINVAL and leaves both assertions red.
#[test]
fn splice_pipe_to_writable_null_and_zero_devices_consumes_bytes() {
    const SYS_OPENAT: u64 = 56;
    const SYS_CLOSE: u64 = 57;
    const SYS_PIPE2: u64 = 59;
    const SYS_READ: u64 = 63;
    const SYS_WRITE: u64 = 64;
    const SYS_SPLICE: u64 = 76;
    const PATH: u64 = 0x4000;
    const PAYLOAD: u64 = 0x4100;
    const PIPE_FDS: u64 = 0x4200;
    const BYTES: &[u8] = b"splice09";

    for device in [b"/dev/null\0".as_slice(), b"/dev/zero\0".as_slice()] {
        let reporter = CompatReporter::default();
        let mut dispatcher = SyscallDispatcher::new();
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
        memory.write_bytes(PATH, device).unwrap();
        memory.write_bytes(PAYLOAD, BYTES).unwrap();

        let run = |dispatcher: &mut SyscallDispatcher,
                   memory: &mut LinearMemory,
                   nr: u64,
                   args: [u64; 6]| {
            dispatcher
                .dispatch(
                    &dispatcher.capture_one_task_context().unwrap(),
                    SyscallRequest::new(nr, SyscallArgs::from(args)),
                    memory,
                    &reporter,
                )
                .expect("dispatch")
        };

        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_PIPE2,
                [PIPE_FDS, 0, 0, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 0 },
        );
        let pair = memory.read_bytes(PIPE_FDS, 8).unwrap();
        let read_fd = i32::from_ne_bytes(pair[0..4].try_into().unwrap()) as u64;
        let write_fd = i32::from_ne_bytes(pair[4..8].try_into().unwrap()) as u64;

        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_WRITE,
                [write_fd, PAYLOAD, BYTES.len() as u64, 0, 0, 0],
            ),
            DispatchOutcome::returned_len_or_errno(BYTES.len()),
        );
        let device_fd = match run(
            &mut dispatcher,
            &mut memory,
            SYS_OPENAT,
            [LINUX_AT_FDCWD, PATH, LINUX_O_WRONLY, 0, 0, 0],
        ) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open writable device failed: {other:?}"),
        };

        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_SPLICE,
                [read_fd, 0, device_fd, 0, BYTES.len() as u64, 0],
            ),
            DispatchOutcome::returned_len_or_errno(BYTES.len()),
        );
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_CLOSE,
                [write_fd, 0, 0, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 0 },
        );
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_READ,
                [read_fd, PAYLOAD, BYTES.len() as u64, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 0 },
        );

        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_PIPE2,
                [PIPE_FDS, 0, 0, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 0 },
        );
        let pair = memory.read_bytes(PIPE_FDS, 8).unwrap();
        let read_fd = i32::from_ne_bytes(pair[0..4].try_into().unwrap()) as u64;
        let write_fd = i32::from_ne_bytes(pair[4..8].try_into().unwrap()) as u64;
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_WRITE,
                [write_fd, PAYLOAD, BYTES.len() as u64, 0, 0, 0],
            ),
            DispatchOutcome::returned_len_or_errno(BYTES.len()),
        );
        let append_fd = match run(
            &mut dispatcher,
            &mut memory,
            SYS_OPENAT,
            [
                LINUX_AT_FDCWD,
                PATH,
                LINUX_O_WRONLY | LINUX_O_APPEND,
                0,
                0,
                0,
            ],
        ) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open append device failed: {other:?}"),
        };
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_SPLICE,
                [read_fd, 0, append_fd, 0, BYTES.len() as u64, 0],
            ),
            DispatchOutcome::errno(LINUX_EINVAL),
        );

        let read_only_fd = match run(
            &mut dispatcher,
            &mut memory,
            SYS_OPENAT,
            [LINUX_AT_FDCWD, PATH, LINUX_O_RDONLY, 0, 0, 0],
        ) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open read-only device failed: {other:?}"),
        };
        assert_eq!(
            run(
                &mut dispatcher,
                &mut memory,
                SYS_SPLICE,
                [read_fd, 0, read_only_fd, 0, BYTES.len() as u64, 0],
            ),
            DispatchOutcome::errno(LINUX_EBADF),
        );
    }
}

struct SpliceTestRig {
    dispatcher: SyscallDispatcher,
    memory: LinearMemory,
    reporter: CompatReporter,
}

impl SpliceTestRig {
    const SYS_FCNTL: u64 = 25;
    const SYS_OPENAT: u64 = 56;
    const SYS_CLOSE: u64 = 57;
    const SYS_PIPE2: u64 = 59;
    const SYS_READ: u64 = 63;
    const SYS_WRITE: u64 = 64;
    const SYS_SENDFILE: u64 = 71;
    const SYS_SPLICE: u64 = 76;
    const SYS_COPY_FILE_RANGE: u64 = 285;

    fn new(mem_size: usize) -> Self {
        Self {
            dispatcher: SyscallDispatcher::new(),
            memory: LinearMemory::new(0x4000, vec![0; mem_size]),
            reporter: CompatReporter::default(),
        }
    }

    fn run(&mut self, nr: u64, args: [u64; 6]) -> DispatchOutcome {
        let context = self.dispatcher.capture_one_task_context().unwrap();
        self.run_in(&context, nr, args)
    }

    fn run_in(
        &mut self,
        context: &crate::kernel::KernelContext,
        nr: u64,
        args: [u64; 6],
    ) -> DispatchOutcome {
        self.dispatcher
            .dispatch(
                context,
                SyscallRequest::new(nr, SyscallArgs::from(args)),
                &mut self.memory,
                &self.reporter,
            )
            .expect("dispatch")
    }

    fn pipe2(&mut self, fds_addr: u64) -> (u64, u64) {
        assert_eq!(
            self.run(Self::SYS_PIPE2, [fds_addr, 0, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 },
        );
        let pair = self.memory.read_bytes(fds_addr, 8).unwrap();
        let rfd = i32::from_ne_bytes(pair[0..4].try_into().unwrap()) as u64;
        let wfd = i32::from_ne_bytes(pair[4..8].try_into().unwrap()) as u64;
        (rfd, wfd)
    }

    fn open(&mut self, path_addr: u64, path: &[u8], flags: u64) -> u64 {
        self.memory.write_bytes(path_addr, path).unwrap();
        match self.run(
            Self::SYS_OPENAT,
            [LINUX_AT_FDCWD, path_addr, flags, 0, 0, 0],
        ) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open {path:?} failed: {other:?}"),
        }
    }

    fn close(&mut self, fd: u64) {
        assert_eq!(
            self.run(Self::SYS_CLOSE, [fd, 0, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 },
        );
    }
}

#[test]
fn m1_close_releases_posix_locks_before_last_alias_or_mapping() {
    let mut h = SpliceTestRig::new(4096);
    let path = "/m1-lock";
    let opened = h.dispatcher.install_fd(
        OpenDescription::File {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            path: path.into(),
            metadata: RootFsMetadata {
                path: path.into(),
                kind: RootFsEntryKind::File,
                mode: 0o600,
                size: 0,
            },
            contents: FileContents::dense(Vec::new()),
            offset: 0,
            writable: true,
        },
        0,
    );
    let DispatchOutcome::Returned { value: fd } = opened else {
        panic!("install file: {opened:?}")
    };
    let description = h.dispatcher.open_file(fd as i32).unwrap().description;
    let mapping = description
        .retain_mapping(crate::kernel::objects::MappingAdmission::Descriptor)
        .unwrap();
    assert_eq!(
        h.run(23, [fd as u64, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 4 }
    );
    let context = h.dispatcher.capture_one_task_context().unwrap();
    let request = LogicalRecordLockRequest {
        file: LeaseFileId::Path(path.into()),
        owner: LogicalRecordLockOwner::from(context.task().key()),
        range: LogicalRecordLockRange { start: 0, end: 10 },
        write: true,
    };
    let competing = LogicalRecordLockRequest {
        owner: LogicalRecordLockOwner::Process {
            pid: i32::MAX,
            serial: 7,
        },
        ..request.clone()
    };
    let locks = Arc::clone(&h.dispatcher.fs.classic_record_locks);
    assert_eq!(locks.try_set(request), Ok(()));
    assert_eq!(locks.try_set(competing.clone()), Err(LINUX_EAGAIN));
    h.close(fd as u64);
    assert_eq!(description.fd_ref_count(), 1, "duplicate still owns OFD");
    assert_eq!(
        locks.try_set(competing),
        Ok(()),
        "close-time, not final-OFD release"
    );
    h.close(4);
    drop(mapping);
}

#[test]
fn native_child_close_replays_posix_lock_release_before_last_alias() {
    use carrick_el1_abi::ipc::fd;
    use carrick_personality_linux::dispatch::CompletionRoute;
    use std::os::fd::IntoRawFd;
    use zerocopy::IntoBytes;

    let mut h = SpliceTestRig::new(4096);
    let temp = tempfile::NamedTempFile::new().unwrap();
    let path = temp.path().to_path_buf();
    let raw = temp.into_file().into_raw_fd();
    let installed = h.dispatcher.install_fd(
        OpenDescription::HostFile {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            host_fd: HostFdRef::new(raw),
            metadata: RootFsMetadata {
                path,
                kind: RootFsEntryKind::File,
                mode: 0o600,
                size: 0,
            },
            writable: true,
        },
        0,
    );
    assert_eq!(installed, DispatchOutcome::Returned { value: 3 });

    let root = h.dispatcher.capture_one_task_context().unwrap();
    let fork_child = |registry_id, name: &str| {
        root.kernel()
            .reserve_fork(
                &root,
                crate::kernel::ClonePlan::from_flags(carrick_abi::LinuxCloneFlags::empty())
                    .unwrap(),
                name.into(),
                None,
            )
            .unwrap()
            .prepare_reference(registry_id)
            .unwrap()
            .commit()
            .unwrap()
            .into_parts()
            .unwrap()
            .0
    };
    let child_a = fork_child(
        carrick_hal::ThreadId::synthetic_for_tests(74_001),
        "native lock owner",
    );
    let child_b = fork_child(
        carrick_hal::ThreadId::synthetic_for_tests(74_002),
        "native lock observer",
    );

    let flock_addr = 0x4000;
    let lock = LinuxFlock64 {
        l_type: LINUX_F_WRLCK as i16,
        l_whence: 0,
        __pad1: [0; 4],
        l_start: 0,
        l_len: 10,
        l_pid: 0,
        __pad2: [0; 4],
    };
    h.memory.write_bytes(flock_addr, lock.as_bytes()).unwrap();
    assert_eq!(
        h.run_in(
            &child_a,
            SpliceTestRig::SYS_FCNTL,
            [3, LINUX_F_SETLK, flock_addr, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        h.run_in(
            &child_a,
            SpliceTestRig::SYS_FCNTL,
            [3, LINUX_F_DUPFD, 4, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 4 },
    );

    let mut query = lock;
    query.l_type = LINUX_F_WRLCK as i16;
    h.memory.write_bytes(flock_addr, query.as_bytes()).unwrap();
    assert_eq!(
        h.run_in(
            &child_b,
            SpliceTestRig::SYS_FCNTL,
            [3, LINUX_F_GETLK, flock_addr, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 },
    );
    let conflict: LinuxFlock64 = h.memory.read_struct(flock_addr).unwrap();
    let conflict_type = conflict.l_type;
    assert_eq!(conflict_type, LINUX_F_WRLCK as i16);

    let owner = Arc::new(crate::el1_ipc::HostIpc::new(1 << 16).unwrap());
    let table = crate::el1_ipc::HostTable::create(Arc::clone(&owner), 64, 8).unwrap();
    let child_files = child_a.resources().files();
    let slot = child_files
        .read_open_files()
        .get(&3)
        .cloned()
        .expect("child fd 3");
    table.replace_slot(fd::Fd(3), &slot).unwrap();
    table.replace_slot(fd::Fd(4), &slot).unwrap();
    let region =
        carrick_test_support::ZeroedBox::leak(carrick_test_support::TestEl1Region::zeroed());
    let map = unsafe {
        &*region
            .as_ptr()
            .add(carrick_el1_abi::EL1_IPC_TABLE_MAP_OFFSET as usize)
            .cast::<carrick_el1_abi::ipc_tables::IpcTableMap>()
    };
    map.publish_owned(child_files.id().raw(), table.id().to_raw())
        .unwrap();
    let tables = carrick_el1_linux::ipc::MapTables(map);
    let venue = carrick_el1_linux::ipc::IpcVenue {
        region: owner.region(),
        tables: &tables,
    };
    let task = carrick_el1_abi::CurrentTask::new();
    task.set(
        carrick_el1_abi::El1TaskId::from_linux_tid(child_a.thread().key().tid.raw()),
        carrick_el1_abi::SnapshotGeneration::from_raw(child_a.thread().key().serial.raw()),
        child_files.id().raw(),
    );
    let counters = carrick_el1_abi::Counters::new();
    let names = carrick_el1_abi::InotifyNameCache::new();
    let run_ring = |nr: u64, fd0: u64| {
        let mut frame = carrick_el1_abi::TrapFrame::default();
        frame.x[8] = nr;
        frame.x[0] = fd0;
        let route = carrick_el1_linux::dispatch::dispatch_syscall_with_native::<
            _,
            carrick_el1::substrate::sched::FakeCpu,
            carrick_el1::substrate::sched::HardwareUserWord,
            _,
            carrick_el1_abi::Aarch64ParkedContext,
        >(
            &mut frame,
            &counters,
            std::slice::from_ref(&task),
            &[],
            &[],
            &[],
            &[],
            &names,
            None,
            Some(&venue),
            None,
            None,
            None,
            None,
            |_| core::ptr::null_mut(),
        );
        (route, frame.x[0] as i64)
    };
    assert_eq!(run_ring(57, 3), (CompletionRoute::WithWork, 0));
    assert_eq!(
        task.linux.take_served_boundary(),
        Some(carrick_el1_abi::ServedBoundary::ReplayOriginal { x0: 3 }),
    );

    // Carrier replay uses the one host close authority. The duplicate in the
    // owned table remains open, but Linux POSIX locks are process/file scoped:
    // closing fd 3 releases them all before another owner asks F_GETLK.
    assert_eq!(
        h.run_in(&child_a, SpliceTestRig::SYS_CLOSE, [3, 0, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 },
    );
    h.memory.write_bytes(flock_addr, query.as_bytes()).unwrap();
    assert_eq!(
        h.run_in(
            &child_b,
            SpliceTestRig::SYS_FCNTL,
            [3, LINUX_F_GETLK, flock_addr, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 },
    );
    let released: LinuxFlock64 = h.memory.read_struct(flock_addr).unwrap();
    let released_type = released.l_type;
    assert_eq!(released_type, LINUX_F_UNLCK as i16);
    assert!(
        owner
            .region()
            .fd(crate::el1_zone::HostLockWait)
            .get(
                fd::TableId::from_raw(map.lookup_owned(child_files.id().raw()).unwrap()),
                fd::Fd(4),
            )
            .is_ok(),
        "native duplicate remains open after closing fd A",
    );
    assert!(map.take_owned(child_files.id().raw()).is_some());
}

#[test]
fn watched_file_close_marks_ring_replay_and_emits_inotify_close() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend
        .set_file_contents("/watched-close", b"payload".to_vec())
        .unwrap();
    let mut h = SpliceTestRig::new(0x1000);
    h.dispatcher.set_fs_backend(Box::new(backend));
    let file_fd = h.open(0x4000, b"/watched-close\0", LINUX_O_RDWR);
    let inotify_fd = match h.run(26, [0, 0, 0, 0, 0, 0]) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("inotify_init1: {other:?}"),
    };
    h.memory.write_bytes(0x4100, b"/watched-close\0").unwrap();
    assert!(matches!(
        h.run(
            27,
            [
                inotify_fd,
                0x4100,
                u64::from(carrick_abi::LINUX_IN_CLOSE_WRITE),
                0,
                0,
                0,
            ],
        ),
        DispatchOutcome::Returned { value } if value > 0
    ));
    let late_fd = h.open(0x4150, b"/watched-close\0", LINUX_O_RDONLY);
    let late = h
        .dispatcher
        .captured_file_table()
        .read_open_files()
        .get(&(late_fd as i32))
        .cloned()
        .expect("file opened after watch");
    assert_eq!(
        late.description.close_effects(),
        carrick_el1_abi::ipc::fd::CloseEffects::INOTIFY_CLOSE,
        "an open after watch registration must retain its close event too",
    );

    let files = h.dispatcher.captured_file_table();
    assert!(
        h.dispatcher
            .fs
            .inotify_registry
            .has_watches_covering("/watched-close")
    );
    let slot = files
        .read_open_files()
        .get(&(file_fd as i32))
        .cloned()
        .expect("watched file slot");
    let ipc = Arc::new(crate::el1_ipc::HostIpc::new(1 << 16).unwrap());
    let table = crate::el1_ipc::HostTable::create(Arc::clone(&ipc), 64, 8).unwrap();
    table
        .replace_slot(carrick_el1_abi::ipc::fd::Fd(file_fd as i32), &slot)
        .unwrap();
    assert_eq!(
        ipc.region()
            .fd(crate::el1_zone::HostLockWait)
            .close_effects(table.id(), carrick_el1_abi::ipc::fd::Fd(file_fd as i32),)
            .unwrap(),
        carrick_el1_abi::ipc::fd::CloseEffects::INOTIFY_CLOSE,
        "watched descriptions must retain close through the host event owner",
    );

    h.close(file_fd);
    let read = h.run(63, [inotify_fd, 0x4200, 0x100, 0, 0, 0]);
    let DispatchOutcome::Returned { value } = read else {
        panic!("read inotify close event: {read:?}")
    };
    assert!(value >= 16);
    let event = h.memory.read_bytes(0x4200, value as usize).unwrap();
    let mask = u32::from_ne_bytes(event[4..8].try_into().unwrap());
    assert_ne!(mask & carrick_abi::LINUX_IN_CLOSE_WRITE, 0);
}

/// pipemass as PID 1: fill the descriptor table, close, and reuse slots.
#[test]
fn serial_host_pipemass_fd_limit_preserves_wait_domains_and_incarnations() {
    use crate::el1_zone::HostLockWait;
    // SAFETY: zero is the valid empty scheduler state; use aligned heap
    // storage because the complete zone is too large for a test stack.
    let zone = unsafe {
        let ptr =
            std::alloc::alloc_zeroed(std::alloc::Layout::new::<carrick_el1_abi::ZoneTables>());
        assert!(!ptr.is_null());
        Box::leak(Box::from_raw(ptr.cast::<carrick_el1_abi::ZoneTables>()))
    };
    crate::el1_zone::with_test_zone(zone, || {
        let metadata = carrick_sched_core::object_wait::ObjectWaitKey::metadata_request(1).unwrap();
        zone.bind_object_wait(metadata, &HostLockWait, &|owned| {
            crate::el1_zone::complete_object_wake(owned.zone(), owned)
        })
        .unwrap();
        let mut h = SpliceTestRig::new(4096);
        const LIMIT: usize = 8193;
        let limit = (LIMIT as u64).to_ne_bytes().repeat(2);
        h.memory.write_bytes(0x4100, &limit).unwrap();
        assert_eq!(
            h.run(261, [0, 7, 0x4100, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        let initial = h.dispatcher.captured_file_table().slot_count();
        // Bare stdio occupies fd numbers 0..3 without open_files entries.
        // slot_count counts only explicit entries, not those three numbers.
        const BARE_STDIO: usize = 3;
        for round in 0..2 {
            let mut pairs = Vec::new();
            for pair in 0..(LIMIT - BARE_STDIO - initial) / 2 {
                let outcome = h.run(SpliceTestRig::SYS_PIPE2, [0x4000, 0, 0, 0, 0, 0]);
                assert_eq!(
                    outcome,
                    DispatchOutcome::Returned { value: 0 },
                    "round {round} pair {pair}"
                );
                let fds = h.memory.read_bytes(0x4000, 8).unwrap();
                pairs.push((
                    i32::from_ne_bytes(fds[0..4].try_into().unwrap()) as u64,
                    i32::from_ne_bytes(fds[4..8].try_into().unwrap()) as u64,
                ));
            }
            assert_eq!(
                h.run(SpliceTestRig::SYS_PIPE2, [0x4000, 0, 0, 0, 0, 0]),
                DispatchOutcome::errno(carrick_abi::LINUX_EMFILE)
            );
            assert_eq!(
                h.dispatcher.captured_file_table().slot_count(),
                LIMIT - BARE_STDIO
            );
            for (reader, writer) in pairs {
                h.close(reader);
                h.close(writer);
            }
            assert_eq!(h.dispatcher.captured_file_table().slot_count(), initial);
            assert!(
                zone.object_wait(metadata, &HostLockWait, &|owned| {
                    crate::el1_zone::complete_object_wake(owned.zone(), owned)
                })
                .is_ok(),
                "IPC must not overwrite metadata's queue generation"
            );
        }
    });
}

#[test]
fn m1_failed_pair_copyout_leaves_no_descriptors_or_reserved_holes() {
    let mut h = SpliceTestRig::new(4096);
    let before = h.dispatcher.captured_file_table().slot_count();
    assert_eq!(
        h.run(SpliceTestRig::SYS_PIPE2, [0, 0, 0, 0, 0, 0]),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
    assert_eq!(h.dispatcher.captured_file_table().slot_count(), before);
    let (reader, writer) = h.pipe2(0x4000);
    assert_eq!((reader, writer), (3, 4));
    h.close(reader);
    h.close(writer);
    assert_eq!(h.pipe2(0x4000), (3, 4));
}

#[test]
fn legacy_aio_nowait_empty_pipe_publishes_eagain_completion() {
    const SYS_IO_SETUP: u64 = 0;
    const SYS_IO_SUBMIT: u64 = 2;
    const SYS_IO_GETEVENTS: u64 = 4;
    const CTX_ADDR: u64 = 0x4300;
    const IOCB_ADDR: u64 = 0x4400;
    const BUF_ADDR: u64 = 0x4500;
    const IOCB_PTR_ADDR: u64 = 0x4600;
    const EVENT_ADDR: u64 = 0x4700;

    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, _write_fd) = rig.pipe2(0x4200);
    assert_eq!(
        rig.run(SYS_IO_SETUP, [1, CTX_ADDR, 0, 0, 0, 0]),
        DispatchOutcome::Returned { value: 0 },
    );
    let ctx = read_u64(&rig.memory, CTX_ADDR).expect("aio context");
    let iocb = LinuxIocb {
        aio_data: 0xfeed_cafe,
        aio_reserved1: crate::linux_abi::LINUX_RWF_NOWAIT as u32,
        aio_lio_opcode: 0,
        aio_fildes: read_fd as u32,
        aio_buf: BUF_ADDR,
        aio_nbytes: 100,
        ..LinuxIocb::default()
    };
    write_kernel_struct_raw(&mut rig.memory, IOCB_ADDR, &iocb).expect("write iocb");
    rig.memory
        .write_bytes(IOCB_PTR_ADDR, &IOCB_ADDR.to_ne_bytes())
        .expect("write iocb pointer");

    assert_eq!(
        rig.run(SYS_IO_SUBMIT, [ctx, 1, IOCB_PTR_ADDR, 0, 0, 0]),
        DispatchOutcome::Returned { value: 1 },
    );
    assert_eq!(
        rig.run(SYS_IO_GETEVENTS, [ctx, 1, 1, EVENT_ADDR, 0, 0],),
        DispatchOutcome::Returned { value: 1 },
    );
    let event: crate::linux_abi::LinuxIoEvent = rig
        .memory
        .read_struct(EVENT_ADDR)
        .expect("read aio completion");
    let data = event.data;
    let obj = event.obj;
    let result = event.result;
    let result2 = event.result2;
    assert_eq!(data, 0xfeed_cafe);
    assert_eq!(obj, IOCB_ADDR);
    assert_eq!(result, -i64::from(LINUX_EAGAIN.get()));
    assert_eq!(result2, 0);
}

#[test]
fn final_pipe_description_close_disarms_fasync_registration() {
    const SYS_DUP: u64 = 23;

    carrick_signal_linux::fasync::fasync_init();
    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    let pipe_id = rig
        .dispatcher
        .host_pipe_pipe_id(read_fd as i32)
        .expect("pipe id");
    if let Some(owner) = carrick_signal_linux::fasync::lookup(pipe_id) {
        carrick_signal_linux::fasync::disarm(pipe_id, owner.registration_id);
    }

    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [read_fd, LINUX_F_SETOWN, 1, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [read_fd, LINUX_F_SETFL, LINUX_O_ASYNC, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 0 },
    );
    assert!(carrick_signal_linux::fasync::lookup(pipe_id).is_some());

    let alias = match rig.run(SYS_DUP, [read_fd, 0, 0, 0, 0, 0]) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("dup read end failed: {other:?}"),
    };
    rig.close(read_fd);
    assert!(
        carrick_signal_linux::fasync::lookup(pipe_id).is_some(),
        "closing one dup must retain the description's registration",
    );
    rig.close(alias);
    assert_eq!(
        carrick_signal_linux::fasync::lookup(pipe_id),
        None,
        "the final description close must reclaim its FASYNC slot",
    );
    rig.close(write_fd);
}

/// Real-time signal used by the `si_fd` tests so `take_lowest_in` isolates the
/// FASYNC delivery from any other pending process signal.
const FASYNC_FD_TEST_SIGNAL: i32 = 34;

impl SpliceTestRig {
    const SYS_DUP: u64 = 23;
    const SYS_GETPID: u64 = 172;

    fn dup(&mut self, fd: u64) -> u64 {
        match self.run(Self::SYS_DUP, [fd, 0, 0, 0, 0, 0]) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("dup {fd} failed: {other:?}"),
        }
    }

    fn fcntl_ok(&mut self, fd: u64, cmd: u64, arg: u64) {
        assert_eq!(
            self.run(Self::SYS_FCNTL, [fd, cmd, arg, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 },
            "fcntl({fd}, {cmd}, {arg})"
        );
    }

    fn write_byte(&mut self, fd: u64) {
        self.memory.write_bytes(0x4300, b"x").unwrap();
        assert_eq!(
            self.run(Self::SYS_WRITE, [fd, 0x4300, 1, 0, 0, 0]),
            DispatchOutcome::Returned { value: 1 }
        );
    }

    /// Own the pipe's FASYNC registration from this process, signalling
    /// [`FASYNC_FD_TEST_SIGNAL`]; `owner_fd` is the descriptor number
    /// `F_SETFL(O_ASYNC)` runs through (the number Linux records as `fa_fd`).
    fn arm_fasync_via(&mut self, owner_fd: u64) {
        let pid = match self.run(Self::SYS_GETPID, [0; 6]) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("getpid failed: {other:?}"),
        };
        self.fcntl_ok(owner_fd, LINUX_F_SETSIG, FASYNC_FD_TEST_SIGNAL as u64);
        self.fcntl_ok(owner_fd, LINUX_F_SETOWN, pid);
        self.fcntl_ok(owner_fd, LINUX_F_SETFL, LINUX_O_ASYNC);
    }

    fn take_fasync_si_fd(&self) -> i32 {
        let context = self.dispatcher.capture_one_task_context().unwrap();
        take_process_sigpoll_fd(&context, FASYNC_FD_TEST_SIGNAL)
    }

    fn assert_no_fasync_signal_pending(&self) {
        let context = self.dispatcher.capture_one_task_context().unwrap();
        assert!(
            context
                .shared()
                .pending_signals()
                .take_lowest_in(carrick_abi::SigSet::EMPTY.with(FASYNC_FD_TEST_SIGNAL))
                .is_none(),
            "no FASYNC signal should be pending",
        );
    }
}

/// Linux `fasync_helper` records `fa_fd` when `O_ASYNC` is enabled and
/// `kill_fasync` delivers that value in `si_fd`; the writer's descriptor
/// number — including a `dup` of the writer end — never appears.
#[test]
fn fasync_si_fd_is_the_registered_fd_not_the_writers_fd() {
    carrick_signal_linux::fasync::fasync_init();
    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    let write_alias = rig.dup(write_fd);
    // Make the three descriptor numbers distinct from each other and from any
    // low-numbered stdio coincidence.
    assert_ne!(read_fd, write_fd);
    assert_ne!(write_fd, write_alias);
    assert_ne!(read_fd, write_alias);
    rig.arm_fasync_via(read_fd);

    rig.write_byte(write_fd);
    assert_eq!(rig.take_fasync_si_fd(), read_fd as i32);
    rig.write_byte(write_alias);
    assert_eq!(
        rig.take_fasync_si_fd(),
        read_fd as i32,
        "a write through a dup'd writer number reports the registered fd",
    );
    rig.assert_no_fasync_signal_pending();

    rig.close(write_alias);
    rig.close(write_fd);
    rig.close(read_fd);
}

/// `kill_fasync` reads the recorded `fa_fd`, not the live fd table: the number
/// stays in `si_fd` after the registering descriptor is closed while another
/// description reference (a `dup`) keeps the registration alive.
#[test]
fn fasync_si_fd_survives_close_of_the_registering_fd_number() {
    carrick_signal_linux::fasync::fasync_init();
    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    let read_alias = rig.dup(read_fd);
    rig.arm_fasync_via(read_fd);
    rig.close(read_fd);

    rig.write_byte(write_fd);
    assert_eq!(
        rig.take_fasync_si_fd(),
        read_fd as i32,
        "the recorded fa_fd is stale-but-reported after its number is closed",
    );

    rig.close(read_alias);
    rig.close(write_fd);
}

/// Linux records `fa_fd` only on the `FASYNC` 0 -> 1 transition. `F_SETOWN` /
/// `F_SETSIG` through another descriptor number must not move it; clearing and
/// re-enabling `O_ASYNC` through that number records the new one.
#[test]
fn fasync_si_fd_changes_only_when_o_async_is_re_enabled() {
    carrick_signal_linux::fasync::fasync_init();
    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    let read_alias = rig.dup(read_fd);
    rig.arm_fasync_via(read_fd);

    // Re-targeting through the alias does not re-register.
    rig.fcntl_ok(read_alias, LINUX_F_SETSIG, FASYNC_FD_TEST_SIGNAL as u64);
    rig.fcntl_ok(read_alias, LINUX_F_SETFL, LINUX_O_ASYNC);
    rig.write_byte(write_fd);
    assert_eq!(rig.take_fasync_si_fd(), read_fd as i32);

    // Clearing O_ASYNC disarms; setting it again through the alias records
    // the alias number.
    rig.fcntl_ok(read_alias, LINUX_F_SETFL, 0);
    rig.write_byte(write_fd);
    rig.assert_no_fasync_signal_pending();
    rig.fcntl_ok(read_alias, LINUX_F_SETFL, LINUX_O_ASYNC);
    rig.write_byte(write_fd);
    assert_eq!(rig.take_fasync_si_fd(), read_alias as i32);

    rig.close(read_alias);
    rig.close(read_fd);
    rig.close(write_fd);
}

/// A blocking pipe write that parks after a partial copy publishes readiness
/// from the continuation, never from a numeric fd: the writer number it ran
/// through may be closed (or reused) by then. Both the first-chunk edge and
/// the edge published when the continuation finishes carry the armed `fa_fd`.
#[test]
fn fasync_si_fd_is_the_armed_fd_across_a_parked_pipe_write() {
    const BUFFER: u64 = 0x8000;
    const CAPACITY: usize = crate::dispatch::fs::pipe::DEFAULT_PIPE_CAPACITY;
    const SLACK: usize = 4096;

    carrick_signal_linux::fasync::fasync_init();
    let mut rig = SpliceTestRig::new(0x30000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    let write_alias = rig.dup(write_fd);
    assert_ne!(read_fd, write_fd);
    assert_ne!(read_fd, write_alias);
    assert_ne!(write_fd, write_alias);
    rig.arm_fasync_via(read_fd);

    // One page more than the pipe holds: the first copy is partial, so the
    // write parks as a continuation through the dup'd writer number.
    let mut blocked = match rig.run(
        SpliceTestRig::SYS_WRITE,
        [write_alias, BUFFER, (CAPACITY + SLACK) as u64, 0, 0, 0],
    ) {
        DispatchOutcome::BlockingWrite(write) => write,
        other => panic!("expected a parked partial pipe write, got {other:?}"),
    };
    assert_eq!(
        rig.take_fasync_si_fd(),
        read_fd as i32,
        "the first chunk's edge reports the armed fd, not the writer's number",
    );
    rig.assert_no_fasync_signal_pending();

    // Both writer numbers close while the continuation is parked; its retained
    // lease keeps the writer endpoint (and the registration) alive.
    rig.close(write_alias);
    rig.close(write_fd);

    // Drain a page so the continuation can finish and publish its own edge.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_READ,
            [read_fd, 0x4300, SLACK as u64, 0, 0, 0]
        ),
        DispatchOutcome::Returned {
            value: SLACK as i64
        },
    );
    match crate::dispatch::drive_blocking_write(
        &mut blocked,
        &carrick_hal::NullHostSignalBridge::default(),
    ) {
        crate::dispatch::BlockingWriteStep::Done(DispatchOutcome::Returned { value }) => {
            assert_eq!(value, (CAPACITY + SLACK) as i64);
        }
        _ => panic!("expected the parked write to complete"),
    }
    assert_eq!(
        rig.take_fasync_si_fd(),
        read_fd as i32,
        "the continuation's edge reports the armed fd after both writer numbers closed",
    );
    rig.assert_no_fasync_signal_pending();

    drop(blocked);
    rig.close(read_fd);
}

/// A description created with `O_ASYNC` already in its status flags never saw
/// an `O_ASYNC` 0 -> 1 `F_SETFL`, so its first synchronisation (here an
/// `F_SETSIG`/`F_SETOWN` through a `dup`) names `fa_fd`; a later one through
/// the original number must not move it.
#[test]
fn fasync_si_fd_for_description_created_with_o_async_is_first_synchronised_fd() {
    carrick_signal_linux::fasync::fasync_init();
    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    let read_alias = rig.dup(read_fd);
    assert_ne!(read_fd, read_alias);
    rig.dispatcher
        .open_file(read_fd as i32)
        .expect("read end")
        .description
        .common()
        .set_status_flags(carrick_abi::LINUX_O_ASYNC);

    let pid = match rig.run(SpliceTestRig::SYS_GETPID, [0; 6]) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("getpid failed: {other:?}"),
    };
    rig.fcntl_ok(read_alias, LINUX_F_SETSIG, FASYNC_FD_TEST_SIGNAL as u64);
    rig.fcntl_ok(read_alias, LINUX_F_SETOWN, pid);
    rig.write_byte(write_fd);
    assert_eq!(
        rig.take_fasync_si_fd(),
        read_alias as i32,
        "the first synchronisation of a born-async description records its number",
    );

    // Refreshing through the original number leaves the recorded one alone.
    rig.fcntl_ok(read_fd, LINUX_F_SETOWN, pid);
    rig.fcntl_ok(read_fd, LINUX_F_SETSIG, FASYNC_FD_TEST_SIGNAL as u64);
    rig.write_byte(write_fd);
    assert_eq!(rig.take_fasync_si_fd(), read_alias as i32);
    rig.assert_no_fasync_signal_pending();

    rig.close(read_alias);
    rig.close(read_fd);
    rig.close(write_fd);
}

/// Splicing FROM readable synthetic character devices into a pipe write end:
/// - /dev/zero and /dev/full yield requested zero bytes (LTP splice08).
/// - /dev/null yields EOF (returns 0).
/// - /dev/random and /dev/urandom yield pseudo-random bytes of requested length.
#[test]
fn splice_synthetic_devices_to_pipe_transfers_bytes_or_eof() {
    let cases: &[(&[u8], usize, bool)] = &[
        (b"/dev/zero\0", 1009, true),
        (b"/dev/full\0", 2018, true),
        (b"/dev/null\0", 1009, false),
        (b"/dev/urandom\0", 64, false),
        (b"/dev/random\0", 64, false),
    ];

    for &(device_path, count, expect_zeroes) in cases {
        let mut rig = SpliceTestRig::new(0x10000);
        let (read_fd, write_fd) = rig.pipe2(0x4200);
        let dev_fd = rig.open(0x4000, device_path, LINUX_O_RDONLY);

        // 0-byte splice always returns 0 without consuming.
        assert_eq!(
            rig.run(SpliceTestRig::SYS_SPLICE, [dev_fd, 0, write_fd, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 },
        );

        // Nonzero splice from synthetic device to pipe.
        let expected_return = if device_path == b"/dev/null\0" {
            0
        } else {
            count as i64
        };
        assert_eq!(
            rig.run(
                SpliceTestRig::SYS_SPLICE,
                [dev_fd, 0, write_fd, 0, count as u64, 0]
            ),
            DispatchOutcome::Returned {
                value: expected_return
            },
        );

        // Read transferred bytes from the pipe to verify.
        if expected_return > 0 {
            assert_eq!(
                rig.run(
                    SpliceTestRig::SYS_READ,
                    [read_fd, 0x5000, count as u64, 0, 0, 0]
                ),
                DispatchOutcome::returned_len_or_errno(count),
            );
            let read_bytes = rig.memory.read_bytes(0x5000, count).unwrap();
            if expect_zeroes {
                assert!(read_bytes.iter().all(|&b| b == 0));
            }
        }

        rig.close(dev_fd);
        rig.close(read_fd);
        rig.close(write_fd);
    }
}

/// Splicing synthetic devices enforces open access mode, offset rules, and genuine pipe requirement:
/// - O_WRONLY synthetic device returns EBADF.
/// - Valid off_in pointer succeeds without altering offset in memory.
/// - Unmapped off_in pointer returns EFAULT.
/// - Splicing between two synthetic devices (no pipe) returns EINVAL.
#[test]
fn splice_synthetic_devices_access_mode_and_offset_rules() {
    let mut rig = SpliceTestRig::new(0x10000);
    let (_read_fd, write_fd) = rig.pipe2(0x4200);
    rig.memory
        .write_bytes(0x4300, &42u64.to_ne_bytes())
        .unwrap();

    // O_WRONLY device as source -> EBADF.
    let dev_wo = rig.open(0x4000, b"/dev/zero\0", LINUX_O_WRONLY);
    assert_eq!(
        rig.run(SpliceTestRig::SYS_SPLICE, [dev_wo, 0, write_fd, 0, 100, 0]),
        DispatchOutcome::errno(LINUX_EBADF),
    );

    // O_RDONLY device as source.
    let dev_ro = rig.open(0x4000, b"/dev/zero\0", LINUX_O_RDONLY);

    // Valid non-NULL off_in succeeds and does not modify the memory offset.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_SPLICE,
            [dev_ro, 0x4300, write_fd, 0, 100, 0]
        ),
        DispatchOutcome::Returned { value: 100 },
    );
    let off_after = u64::from_ne_bytes(
        rig.memory
            .read_bytes(0x4300, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(off_after, 42);

    // Unmapped/faulty off_in returns EFAULT.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_SPLICE,
            [dev_ro, 0xdeadbeef0000, write_fd, 0, 100, 0]
        ),
        DispatchOutcome::errno(LINUX_EFAULT),
    );

    // Splice between two synthetic devices (neither end is a pipe) returns EINVAL.
    let null_rw = rig.open(0x4020, b"/dev/null\0", LINUX_O_RDWR);
    assert_eq!(
        rig.run(SpliceTestRig::SYS_SPLICE, [dev_ro, 0, null_rw, 0, 100, 0]),
        DispatchOutcome::errno(LINUX_EINVAL),
    );
}

/// Splicing synthetic devices into a pipe respects pipe write room:
/// - Transfers only up to available room.
/// - Full pipe returns WaitOnFds under blocking mode, parking on pipe readiness and carrying slot authorities.
/// - Full pipe returns EAGAIN under nonblocking mode.
#[test]
fn splice_synthetic_devices_pipe_capacity_and_nonblocking() {
    let mut rig = SpliceTestRig::new(0x20000);
    let (_read_fd, write_fd) = rig.pipe2(0x4200);
    let dev_fd = rig.open(0x4000, b"/dev/zero\0", LINUX_O_RDONLY);

    // Splice 100 bytes into empty pipe.
    assert_eq!(
        rig.run(SpliceTestRig::SYS_SPLICE, [dev_fd, 0, write_fd, 0, 100, 0]),
        DispatchOutcome::Returned { value: 100 },
    );

    // Fill the pipe to capacity.
    let room = rig
        .dispatcher
        .splice_pipe_write_room(write_fd as i32)
        .unwrap_or(0);
    if room > 0 {
        assert_eq!(
            rig.run(
                SpliceTestRig::SYS_WRITE,
                [write_fd, 0x5000, room as u64, 0, 0, 0]
            ),
            DispatchOutcome::returned_len_or_errno(room),
        );
    }
    assert_eq!(
        rig.dispatcher.splice_pipe_write_room(write_fd as i32),
        Some(0),
        "full in-memory pipe must report zero room"
    );

    let (write_poll_fd, poll_events) = match &*rig
        .dispatcher
        .open_file(write_fd as i32)
        .expect("write file")
        .description
        .inspect()
        .expect("open description")
    {
        OpenDescription::PipeWriter { pipe, .. } => (
            pipe.write_poll_fd()
                .expect("pipe must have write poll fd")
                .raw(),
            libc::POLLIN,
        ),
        OpenDescription::HostPipe { host_fd, .. } => (host_fd.raw(), libc::POLLOUT),
        other => panic!("unexpected open description: {other:?}"),
    };

    let dev_authority = rig
        .dispatcher
        .captured_slot_authority(dev_fd as i32)
        .expect("dev authority");
    let pipe_authority = rig
        .dispatcher
        .captured_slot_authority(write_fd as i32)
        .expect("pipe authority");

    // Blocking splice on full pipe must return WaitOnFds parking on pipe readiness
    // and carrying both in and out slot authorities.
    let outcome = rig.run(SpliceTestRig::SYS_SPLICE, [dev_fd, 0, write_fd, 0, 100, 0]);
    let DispatchOutcome::WaitOnFds {
        fds,
        timeout,
        sig_mask,
        completion,
    } = outcome
    else {
        panic!("expected blocking splice on full pipe to return WaitOnFds, got {outcome:?}");
    };
    assert_eq!(timeout, None);
    assert_eq!(
        completion,
        FdWaitCompletion::Fd {
            on_timeout: LINUX_EAGAIN.guest_retval()
        }
    );
    assert_eq!(sig_mask, carrick_abi::WaitSigMask::NONE);
    assert_eq!(
        fds.first(),
        Some((write_poll_fd, poll_events)),
        "full pipe must park on pipe readiness fd"
    );
    let auths = fds.logical_authorities_for_test();
    assert!(
        auths.contains(&dev_authority),
        "WaitOnFds must contain input slot authority"
    );
    assert!(
        auths.contains(&pipe_authority),
        "WaitOnFds must contain output slot authority"
    );

    // Splicing with SPLICE_F_NONBLOCK into full pipe returns EAGAIN.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_SPLICE,
            [
                dev_fd,
                0,
                write_fd,
                0,
                100,
                carrick_abi::LINUX_SPLICE_F_NONBLOCK
            ],
        ),
        DispatchOutcome::errno(LINUX_EAGAIN),
    );
}

/// sendfile and copy_file_range reject synthetic devices with EINVAL (no widening).
#[test]
fn sendfile_and_copy_file_range_reject_synthetic_device() {
    let mut rig = SpliceTestRig::new(0x10000);
    let (_read_fd, write_fd) = rig.pipe2(0x4200);
    let dev_fd = rig.open(0x4000, b"/dev/zero\0", LINUX_O_RDONLY);

    // copy_file_range rejects SyntheticDevice with EINVAL.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_COPY_FILE_RANGE,
            [dev_fd, 0, write_fd, 0, 100, 0]
        ),
        DispatchOutcome::errno(LINUX_EINVAL),
    );

    // sendfile rejects SyntheticDevice with EINVAL.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_SENDFILE,
            [write_fd, dev_fd, 0, 100, 0, 0]
        ),
        DispatchOutcome::errno(LINUX_EINVAL),
    );
}

#[test]
fn splice_pushback_keeps_large_stages_chunked() {
    let mut pushback = fs::SplicePushback::default();
    let bytes = vec![0x5a; 1024 * 1024];

    pushback.push_front(&bytes);

    assert_eq!(pushback.len(), bytes.len());
    assert_eq!(pushback.chunk_count_for_tests(), 1);

    let mut drained = Vec::new();
    pushback.take_into(4096, &mut drained);

    assert_eq!(drained, &bytes[..4096]);
    assert_eq!(pushback.len(), bytes.len() - 4096);
    assert_eq!(pushback.chunk_count_for_tests(), 1);
}

#[test]
fn splice_pushback_moves_owned_full_chunks_without_copy() {
    let mut pushback = fs::SplicePushback::default();
    let bytes = vec![0x33; 1024 * 1024];
    let ptr = bytes.as_ptr();

    pushback.push_back_owned(bytes);
    let drained = pushback.take_vec(1024 * 1024);

    assert_eq!(drained.as_ptr(), ptr);
    assert_eq!(drained.len(), 1024 * 1024);
    assert!(pushback.is_empty());
}

#[test]
fn vfs_open_fallthrough_does_not_build_open_context() {
    fd_helpers::reset_open_fd_numbers_calls();

    let dispatcher = SyscallDispatcher::new();
    let outcome = dispatcher.try_vfs_open(
        &dispatcher.exact_signal_context_for_test(),
        None,
        "/tmp/not-a-vfs-mount",
        LINUX_O_RDWR,
        0,
        0,
        None,
    );

    assert_eq!(outcome, VfsOpenAttempt::FallThrough);
    assert_eq!(
        fd_helpers::open_fd_numbers_calls(),
        0,
        "unmounted rootfs/overlay opens should fall through before building OpenContext"
    );
}

#[test]
fn bind_mount_rejects_o_directory_for_regular_file() {
    let host = tempfile::tempdir().unwrap();
    std::fs::write(host.path().join("target"), b"old").unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        "/bind",
        Box::new(carrick_vfs::BindVfs::new("/bind", host.path(), false)),
    );

    let before = dispatcher.open_fd_numbers();
    for flags in [
        crate::linux_abi::LINUX_O_PATH | LINUX_O_DIRECTORY,
        LINUX_O_WRONLY | LINUX_O_TRUNC | LINUX_O_DIRECTORY,
    ] {
        let outcome = dispatcher
            .open_at_path_string(
                &dispatcher.exact_signal_context_for_test(),
                None,
                OpenAtArgs {
                    dirfd: LINUX_AT_FDCWD,
                    path: "/bind/target",
                    flags,
                    mode: 0,
                },
                &reporter,
            )
            .unwrap();
        assert_eq!(outcome, DispatchOutcome::errno(LINUX_ENOTDIR));
        assert_eq!(dispatcher.open_fd_numbers(), before);
        assert_eq!(std::fs::read(host.path().join("target")).unwrap(), b"old");
    }
    let create = dispatcher
        .open_at_path_string(
            &dispatcher.exact_signal_context_for_test(),
            None,
            OpenAtArgs {
                dirfd: LINUX_AT_FDCWD,
                path: "/bind/missing",
                flags: LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_DIRECTORY,
                mode: 0o600,
            },
            &reporter,
        )
        .unwrap();
    assert_eq!(create, DispatchOutcome::errno(LINUX_EINVAL));
    assert!(!host.path().join("missing").exists());

    assert!(matches!(
        dispatcher
            .open_at_path_string(
                &dispatcher.exact_signal_context_for_test(),
                None,
                OpenAtArgs {
                    dirfd: LINUX_AT_FDCWD,
                    path: "/bind",
                    flags: crate::linux_abi::LINUX_O_PATH | LINUX_O_DIRECTORY,
                    mode: 0,
                },
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { .. }
    ));
}

#[test]
fn independent_bind_cohorts_observe_shared_host_namespace() {
    let host = tempfile::tempdir().unwrap();
    std::fs::create_dir(host.path().join("old")).unwrap();
    std::fs::write(host.path().join("old/file"), b"original").unwrap();
    let mut a = SyscallDispatcher::new();
    let mut b = SyscallDispatcher::new();
    let bind_cohorts = std::sync::Arc::default();
    for dispatcher in [&mut a, &mut b] {
        dispatcher.set_bind_cache_cohorts(std::sync::Arc::clone(&bind_cohorts));
        dispatcher.register_mount(
            "/bind",
            Box::new(carrick_vfs::BindVfs::new("/bind", host.path(), false)),
        );
    }
    assert!(!std::sync::Arc::ptr_eq(
        &a.fs.rootfs_vfs.dentry_cache.coherence,
        &b.fs.rootfs_vfs.dentry_cache.coherence,
    ));
    let lookup = |path: &str| {
        let resolved = b.fs_view().resolve_at_path(LINUX_AT_FDCWD, path)?;
        b.fs_view().layered_metadata(&resolved)
    };
    assert_eq!(lookup("/bind/old/file").unwrap().size, 8);
    assert!(lookup("/bind/new/file").is_err());
    a.fs.vfs_mounts
        .resolve("/bind/old")
        .unwrap()
        .vfs
        .rename("/bind/old", "/bind/new")
        .unwrap();
    assert!(lookup("/bind/old/file").is_err());
    assert_eq!(lookup("/bind/new/file").unwrap().size, 8);
    a.fs.vfs_mounts
        .resolve("/bind/new/file")
        .unwrap()
        .vfs
        .unlink("/bind/new/file")
        .unwrap();
    assert!(lookup("/bind/new/file").is_err());
    assert!(matches!(
        a.open_at_path_string(
            &a.exact_signal_context_for_test(),
            None,
            OpenAtArgs {
                dirfd: LINUX_AT_FDCWD,
                path: "/bind/new/file",
                flags: LINUX_O_WRONLY | LINUX_O_CREAT,
                mode: 0o644
            },
            &CompatReporter::default(),
        )
        .unwrap(),
        DispatchOutcome::Returned { .. }
    ));
    assert_eq!(lookup("/bind/new/file").unwrap().size, 0);
    std::fs::write(host.path().join("new/file"), b"replacement").unwrap();
    assert_eq!(lookup("/bind/new/file").unwrap().size, 11);
}

#[test]
fn independent_bind_cohorts_observe_replaced_intermediate_symlink() {
    let host = tempfile::tempdir().unwrap();
    std::fs::create_dir(host.path().join("old")).unwrap();
    std::fs::create_dir(host.path().join("new")).unwrap();
    std::fs::write(host.path().join("old/file"), b"old").unwrap();
    std::fs::write(host.path().join("new/file"), b"replacement").unwrap();
    std::os::unix::fs::symlink("old", host.path().join("link")).unwrap();
    std::os::unix::fs::symlink("new", host.path().join("next")).unwrap();
    let aliases = tempfile::tempdir().unwrap();
    let alias = aliases.path().join("same-source");
    std::os::unix::fs::symlink(host.path(), &alias).unwrap();
    let mut a = SyscallDispatcher::new();
    let mut b = SyscallDispatcher::new();
    let bind_cohorts = std::sync::Arc::default();
    for (dispatcher, source) in [(&mut a, host.path()), (&mut b, alias.as_path())] {
        dispatcher.set_bind_cache_cohorts(std::sync::Arc::clone(&bind_cohorts));
        dispatcher.register_mount(
            "/bind",
            Box::new(carrick_vfs::BindVfs::new("/bind", source, false)),
        );
    }
    let unrelated = tempfile::tempdir().unwrap();
    std::fs::write(unrelated.path().join("stable"), b"stable").unwrap();
    b.register_mount(
        "/other",
        Box::new(carrick_vfs::BindVfs::new("/other", unrelated.path(), false)),
    );
    b.fs_view()
        .resolve_at_path(LINUX_AT_FDCWD, "/other/stable")
        .unwrap();
    let root = &b.fs.rootfs_vfs.dentry_cache.coherence;
    let root_before = [
        root.current_generation(),
        root.current_dir_generation(),
        root.current_marker_generation(),
        root.current_meta_generation(),
    ];
    let resolve = || {
        b.fs_view()
            .resolve_at_path(LINUX_AT_FDCWD, "/bind/link/file")
            .unwrap()
    };
    assert_eq!(resolve(), "/bind/old/file");
    a.fs.vfs_mounts
        .resolve("/bind/next")
        .unwrap()
        .vfs
        .rename("/bind/next", "/bind/link")
        .unwrap();
    assert_eq!(resolve(), "/bind/new/file");
    assert_eq!(
        [
            root.current_generation(),
            root.current_dir_generation(),
            root.current_marker_generation(),
            root.current_meta_generation()
        ],
        root_before
    );
    assert!(
        b.fs.resolve_cache
            .get("/other/stable", root.current_generation())
            .is_some(),
        "unrelated bind cache entry must remain valid"
    );
}

#[test]
fn f_add_seals_waits_for_alias_dispatch_and_publishes_under_same_exclusion() {
    let dispatcher = std::sync::Arc::new(SyscallDispatcher::new());
    let common = std::sync::Arc::new(crate::kernel::DescriptionCommon::new(LINUX_O_RDWR));
    common.set_seals(Some(0));
    let description = std::sync::Arc::new(RwLock::new(OpenDescription::SyntheticFile {
        base: OpenDescriptionBase::new(0),
        path: "/memfd:test".to_string(),
        contents: Vec::new(),
        offset: 0,
        origin: carrick_vfs::SyntheticOrigin::Blob,
    }));
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_common(
                std::sync::Arc::clone(&description),
                std::sync::Arc::clone(&common),
                0,
            ),
        )
        .expect("install sealable fd");

    dispatcher.with_host_alias_dispatch_for_test(|guard| {
        let sibling = std::sync::Arc::clone(&dispatcher);
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (outcome_tx, outcome_rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::spawn(move || {
            let reporter = CompatReporter::default();
            let mut memory = LinearMemory::new(0x1000, vec![0; 0x1000]);
            started_tx.send(()).expect("report F_ADD_SEALS start");
            let outcome = sibling
                .dispatch_normalized_mutation_for_test(
                    &sibling.capture_one_task_context().unwrap(),
                    SyscallRequest::new(
                        25,
                        SyscallArgs::from([
                            fd as u64,
                            LINUX_F_ADD_SEALS,
                            u64::from(carrick_abi::LinuxMemfdSeals::SHRINK.bits()),
                            0,
                            0,
                            0,
                        ]),
                    ),
                    &mut memory,
                    &reporter,
                    None,
                )
                .expect("fcntl is a claimed syscall")
                .expect("F_ADD_SEALS must not be a fatal DispatchError");
            outcome_tx
                .send(outcome)
                .expect("report F_ADD_SEALS outcome");
        });

        started_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .expect("F_ADD_SEALS thread reached dispatch");
        assert!(
            outcome_rx
                .recv_timeout(std::time::Duration::from_millis(25))
                .is_err(),
            "F_ADD_SEALS raced an in-flight alias dispatch"
        );
        assert_eq!(
            common.seals(),
            Some(carrick_abi::LinuxMemfdSeals::empty().bits())
        );

        drop(guard);

        assert_eq!(
            outcome_rx
                .recv_timeout(std::time::Duration::from_secs(1))
                .expect("F_ADD_SEALS resumes after alias dispatch exits"),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(
            common.seals(),
            Some(carrick_abi::LinuxMemfdSeals::SHRINK.bits())
        );
        thread.join().expect("join F_ADD_SEALS thread");
    });
}

#[test]
fn bind_mount_setxattr_reports_unsupported_instead_of_missing() {
    let host = tempfile::tempdir().unwrap();
    std::fs::write(host.path().join("target"), b"payload").unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.register_mount(
        "/bind",
        Box::new(carrick_vfs::BindVfs::new("/bind", host.path(), false)),
    );
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"/bind/target\0").unwrap();
    memory.write_bytes(0x4100, b"security.test\0").unwrap();
    memory.write_bytes(0x4200, b"x").unwrap();

    let target = XattrTarget::Path {
        path: GuestPtr(0x4000),
        follow: true,
    };
    let outcome = dispatcher
        .setxattr(
            &mut memory,
            target,
            GuestPtr(0x4100),
            GuestPtr(0x4200),
            1,
            0,
        )
        .unwrap();
    assert_eq!(outcome, DispatchOutcome::errno(LINUX_ENOTSUP));

    let invalid = dispatcher
        .setxattr(
            &mut memory,
            target,
            GuestPtr(0x4100),
            GuestPtr(0x4200),
            1,
            (crate::linux_abi::LINUX_XATTR_CREATE | crate::linux_abi::LINUX_XATTR_REPLACE) as u64,
        )
        .unwrap();
    assert_eq!(invalid, DispatchOutcome::errno(LINUX_EINVAL));

    let mut readonly = SyscallDispatcher::new();
    readonly.register_mount(
        "/bind",
        Box::new(carrick_vfs::BindVfs::new("/bind", host.path(), true)),
    );
    let readonly_result = readonly
        .setxattr(
            &mut memory,
            target,
            GuestPtr(0x4100),
            GuestPtr(0x4200),
            1,
            0,
        )
        .unwrap();
    assert_eq!(readonly_result, DispatchOutcome::errno(LINUX_EROFS));

    memory.write_bytes(0x4000, b"/dev/null\0").unwrap();
    memory.write_bytes(0x4100, b"user.test\0").unwrap();
    let device = SyscallDispatcher::new()
        .setxattr(
            &mut memory,
            XattrTarget::Path {
                path: GuestPtr(0x4000),
                follow: true,
            },
            GuestPtr(0x4100),
            GuestPtr(0x4200),
            1,
            0,
        )
        .unwrap();
    assert_eq!(device, DispatchOutcome::errno(LINUX_EPERM));
}

#[test]
fn sync_file_range_rejects_synthetic_character_device_with_espipe() {
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x100]);
    memory.write_bytes(0x4000, b"/dev/null\0").unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(56, SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 3 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &dispatcher.capture_one_task_context().unwrap(),
                // sync_file_range(fd, 0, 1, SYNC_FILE_RANGE_WAIT_AFTER)
                SyscallRequest::new(84, SyscallArgs::from([3, 0, 1, 4, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_ESPIPE)
    );
}

#[test]
fn memory_file_open_does_not_duplicate_path_record_for_proc_fd() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend
        .set_file_contents("/regular.bin", b"payload".to_vec())
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"/regular.bin\0").unwrap();

    let context = dispatcher.capture_one_task_context().unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(56, SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]),),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 3 }
    );

    memory.write_bytes(0x4100, b"/proc/self/fd/3\0").unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    78,
                    SyscallArgs::from([LINUX_AT_FDCWD, 0x4100, 0x4200, 64, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 12 }
    );
    assert_eq!(
        memory.read_bytes(0x4200, 12).unwrap(),
        b"/regular.bin".to_vec()
    );
    assert!(reporter.finish().unhandled_syscalls.is_empty());
}

#[test]
fn rlimit_fsize_straddling_regular_write_returns_only_the_limit_prefix() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"/fsize-limit\0").unwrap();
    memory
        .write_bytes(
            0x4100,
            &[10_u64.to_le_bytes(), 10_u64.to_le_bytes()].concat(),
        )
        .unwrap();
    memory
        .write_bytes(0x4200, b"abcdefghijklmnopqrstuvwxyz")
        .unwrap();

    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    261,
                    SyscallArgs::from([0, carrick_abi::LINUX_RLIMIT_FSIZE, 0x4100, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    let fd = match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                56,
                SyscallArgs::from([
                    LINUX_AT_FDCWD,
                    0x4000,
                    LINUX_O_CREAT | LINUX_O_WRONLY,
                    0o644,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("open regular file failed: {other:?}"),
    };

    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(64, SyscallArgs::from([fd as u64, 0x4200, 26, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 10 }
    );
    let open = dispatcher
        .open_file(fd)
        .expect("created regular file remains open");
    let description =
        crate::kernel::FileDescription::inspect(&open.description).expect("open description");
    let OpenDescription::File { contents, .. } = &*description else {
        panic!("expected in-memory regular-file description");
    };
    assert_eq!(contents.len().unwrap(), 10);
    let mut buf = vec![0u8; 10];
    assert_eq!(contents.read_at(0, &mut buf).unwrap(), 10);
    assert_eq!(buf, b"abcdefghij");
}

/// `close(2)` must retire the descriptor's `fd_open_paths` entry.
///
/// Only one close path used to clear it, so a path-opened descriptor left
/// a permanent entry claiming a freed fd number. The K1 coherent snapshot
/// refuses such a table, which is how this surfaced: a live
/// `carrick debug hvpatch-kernel` against `sleep` under HVPatch reported
/// "file-table open-path index names no live slot" with the orphan
/// `(3, "/usr/lib/locale/C.utf8/LC_CTYPE")` — glibc's locale file, opened,
/// mapped, and closed during startup.
#[test]
fn close_retires_the_fd_open_path_entry() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend
        .set_file_contents("/locale.bin", b"payload".to_vec())
        .unwrap();

    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x400]);
    memory.write_bytes(0x4000, b"/locale.bin\0").unwrap();

    let context = dispatcher.capture_one_task_context().unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(56, SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]),),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 3 }
    );
    assert!(
        context
            .resources()
            .files()
            .read_fd_open_paths()
            .contains_key(&3),
        "a path-opened host descriptor must record its open path"
    );

    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(57, SyscallArgs::from([3, 0, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(
        context.resources().files().read_fd_open_paths().is_empty(),
        "close must retire the open-path entry; a freed fd cannot own a path"
    );
}

#[test]
fn openat2_resolve_no_symlinks_rejects_link_path() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend
        .set_file_contents("/target", b"payload".to_vec())
        .unwrap();
    backend.symlink("target", "/link").unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/link\0").unwrap();

    assert_eq!(
        dispatch_openat2_for_test(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_RDONLY,
            0,
            LINUX_RESOLVE_NO_SYMLINKS,
        )
        .unwrap(),
        DispatchOutcome::errno(crate::linux_abi::LINUX_ELOOP)
    );
}

#[test]
fn openat2_rejects_unknown_and_invalid_opath_flag_combinations() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend
        .set_file_contents("/regular", b"payload".to_vec())
        .unwrap();
    backend.make_dir("/empty").unwrap();

    let invalid_cases = [
        (
            "O_PATH|O_RDWR",
            "/regular",
            crate::linux_abi::LINUX_O_PATH | LINUX_O_RDWR,
            0,
        ),
        (
            "O_PATH|O_WRONLY",
            "/regular",
            crate::linux_abi::LINUX_O_PATH | LINUX_O_WRONLY,
            0,
        ),
        (
            "O_PATH|O_CREAT",
            "/regular",
            crate::linux_abi::LINUX_O_PATH | LINUX_O_CREAT,
            0o644,
        ),
        (
            "O_PATH|O_TRUNC",
            "/regular",
            crate::linux_abi::LINUX_O_PATH | LINUX_O_TRUNC,
            0,
        ),
        (
            "O_PATH|O_TMPFILE|O_WRONLY",
            "/empty",
            crate::linux_abi::LINUX_O_PATH
                | crate::linux_abi::LINUX_O_TMPFILE
                | LINUX_O_DIRECTORY
                | LINUX_O_WRONLY,
            0o644,
        ),
        ("unknown flag bit", "/regular", 1_u64 << 62, 0),
    ];

    for (label, path, flags, mode) in invalid_cases {
        let mut dispatcher = SyscallDispatcher::new();
        dispatcher.set_fs_backend(Box::new(backend.clone()));
        let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
        let mut path_bytes = path.as_bytes().to_vec();
        path_bytes.push(0);
        memory.write_bytes(0x4000, &path_bytes).unwrap();

        assert_eq!(
            dispatch_openat2_for_test(
                &mut dispatcher,
                &mut memory,
                LINUX_AT_FDCWD,
                0x4000,
                flags,
                mode,
                0,
            )
            .unwrap(),
            DispatchOutcome::errno(LINUX_EINVAL),
            "{label}"
        );
    }
}

#[test]
fn openat2_resolve_beneath_rejects_dotdot_escape() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend.make_dir("/root").unwrap();
    backend.make_dir("/root/dir").unwrap();
    backend
        .set_file_contents("/root/outside", b"payload".to_vec())
        .unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let reporter = CompatReporter::default();
    memory.write_bytes(0x4000, b"/root/dir\0").unwrap();
    let dirfd = match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(
                56,
                SyscallArgs::from([
                    LINUX_AT_FDCWD,
                    0x4000,
                    LINUX_O_RDONLY | crate::linux_abi::LINUX_O_DIRECTORY,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("directory open failed: {other:?}"),
    };
    memory.write_bytes(0x4100, b"../outside\0").unwrap();

    assert_eq!(
        dispatch_openat2_for_test(
            &mut dispatcher,
            &mut memory,
            dirfd,
            0x4100,
            LINUX_O_RDONLY,
            0,
            LINUX_RESOLVE_BENEATH,
        )
        .unwrap(),
        DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV)
    );
}

#[test]
fn openat2_resolve_no_xdev_rejects_proc_mount_crossing() {
    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/proc/self/status\0").unwrap();

    assert_eq!(
        dispatch_openat2_for_test(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_RDONLY,
            0,
            LINUX_RESOLVE_NO_XDEV,
        )
        .unwrap(),
        DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV)
    );
}

#[test]
fn openat2_resolve_no_magiclinks_rejects_proc_fd_reopen() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend
        .set_file_contents("/regular.bin", b"payload".to_vec())
        .unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    memory.write_bytes(0x4000, b"/regular.bin\0").unwrap();
    let fd = match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(
                56,
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_O_RDONLY, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        other => panic!("regular open failed: {other:?}"),
    };
    let proc_fd_path = format!("/proc/self/fd/{fd}\0");
    memory.write_bytes(0x4100, proc_fd_path.as_bytes()).unwrap();

    assert_eq!(
        dispatch_openat2_for_test(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            0x4100,
            LINUX_O_RDONLY,
            0,
            LINUX_RESOLVE_NO_MAGICLINKS,
        )
        .unwrap(),
        DispatchOutcome::errno(crate::linux_abi::LINUX_ELOOP)
    );
}

#[test]
fn openat2_resolve_in_root_rejects_absolute_escape() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend.make_dir("/root").unwrap();
    backend
        .set_file_contents("/outside", b"payload".to_vec())
        .unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let reporter = CompatReporter::default();
    memory.write_bytes(0x4000, b"/root\0").unwrap();
    let dirfd = match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(
                56,
                SyscallArgs::from([
                    LINUX_AT_FDCWD,
                    0x4000,
                    LINUX_O_RDONLY | crate::linux_abi::LINUX_O_DIRECTORY,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("root dir open failed: {other:?}"),
    };
    memory.write_bytes(0x4100, b"/outside\0").unwrap();

    assert_eq!(
        dispatch_openat2_for_test(
            &mut dispatcher,
            &mut memory,
            dirfd,
            0x4100,
            LINUX_O_RDONLY,
            0,
            LINUX_RESOLVE_IN_ROOT,
        )
        .unwrap(),
        DispatchOutcome::errno(crate::linux_abi::LINUX_ENOENT)
    );
}

#[test]
fn openat2_resolve_in_root_clamps_parent_components_at_dirfd() {
    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend.make_dir("/root").unwrap();
    backend
        .set_file_contents("/root/regfile", b"payload".to_vec())
        .unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let reporter = CompatReporter::default();
    memory.write_bytes(0x4000, b"/root\0").unwrap();
    let dirfd = match dispatcher
        .dispatch(
            &dispatcher.capture_one_task_context().unwrap(),
            SyscallRequest::new(
                56,
                SyscallArgs::from([
                    LINUX_AT_FDCWD,
                    0x4000,
                    LINUX_O_RDONLY | crate::linux_abi::LINUX_O_DIRECTORY,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("root dir open failed: {other:?}"),
    };
    memory.write_bytes(0x4100, b"../../regfile\0").unwrap();

    assert!(matches!(
        dispatch_openat2_for_test(
            &mut dispatcher,
            &mut memory,
            dirfd,
            0x4100,
            LINUX_O_RDONLY,
            0,
            LINUX_RESOLVE_IN_ROOT,
        )
        .unwrap(),
        DispatchOutcome::Returned { value } if value >= 0
    ));
}

const LINUX_RESOLVE_NO_XDEV: u64 = 0x01;
const LINUX_RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const LINUX_RESOLVE_NO_SYMLINKS: u64 = 0x04;
const LINUX_RESOLVE_BENEATH: u64 = 0x08;
const LINUX_RESOLVE_IN_ROOT: u64 = 0x10;

fn dispatch_openat2_for_test(
    dispatcher: &mut SyscallDispatcher,
    memory: &mut LinearMemory,
    dirfd: u64,
    path_addr: u64,
    flags: u64,
    mode: u64,
    resolve: u64,
) -> Result<DispatchOutcome, DispatchError> {
    const HOW_ADDR: u64 = 0x4f00;
    memory.write_bytes(HOW_ADDR, &flags.to_le_bytes()).unwrap();
    memory
        .write_bytes(HOW_ADDR + 8, &mode.to_le_bytes())
        .unwrap();
    memory
        .write_bytes(HOW_ADDR + 16, &resolve.to_le_bytes())
        .unwrap();
    dispatcher.dispatch(
        &dispatcher.capture_one_task_context().unwrap(),
        SyscallRequest::new(
            437,
            SyscallArgs::from([
                dirfd,
                path_addr,
                HOW_ADDR,
                crate::linux_abi::LINUX_OPEN_HOW_SIZE,
                0,
                0,
            ]),
        ),
        memory,
        &CompatReporter::default(),
    )
}

#[test]
fn hvpatch_ofd_locks_conflict_with_posix_and_other_ofd() {
    let locks = LogicalRecordLocks::default();
    let file = LeaseFileId::Path("/test-ofd".to_owned());
    let posix = LogicalRecordLockRequest {
        file: file.clone(),
        owner: LogicalRecordLockOwner::Process {
            pid: 100,
            serial: 1,
        },
        range: LogicalRecordLockRange { start: 0, end: 50 },
        write: true,
    };
    let ofd1 = LogicalRecordLockRequest {
        file: file.clone(),
        owner: LogicalRecordLockOwner::Ofd(0x1000),
        range: LogicalRecordLockRange { start: 0, end: 50 },
        write: true,
    };
    let ofd2 = LogicalRecordLockRequest {
        file: file.clone(),
        owner: LogicalRecordLockOwner::Ofd(0x2000),
        range: LogicalRecordLockRange { start: 0, end: 50 },
        write: false,
    };

    assert_eq!(locks.try_set(posix.clone()), Ok(()));
    // OFD lock conflicts with POSIX lock
    assert_eq!(locks.try_set(ofd1.clone()), Err(LINUX_EAGAIN));

    // Release POSIX lock
    locks.unlock(&posix.file, posix.owner, posix.range);

    // OFD1 acquires exclusive
    assert_eq!(locks.try_set(ofd1.clone()), Ok(()));
    // OFD2 read lock conflicts with OFD1 write lock
    assert_eq!(locks.try_set(ofd2.clone()), Err(LINUX_EAGAIN));

    // Release OFD1 via release_ofd
    locks.release_ofd(&file, 0x1000);
    // Now OFD2 can acquire
    assert_eq!(locks.try_set(ofd2.clone()), Ok(()));
}

#[test]
fn hvpatch_flock_shared_and_exclusive_semantics() {
    let locks = LogicalRecordLocks::default();
    let file = LeaseFileId::Path("/test-flock".to_owned());

    // OFD 1 and OFD 2 acquire shared flock
    assert_eq!(locks.try_flock(file.clone(), 0x1000, false), Ok(()));
    assert_eq!(locks.try_flock(file.clone(), 0x2000, false), Ok(()));

    // OFD 3 tries exclusive flock -> conflicts
    assert_eq!(
        locks.try_flock(file.clone(), 0x3000, true),
        Err(LINUX_EAGAIN)
    );

    // Unlock OFD 1 and OFD 2
    locks.unlock_flock(&file, 0x1000);
    locks.unlock_flock(&file, 0x2000);

    // OFD 3 acquires exclusive flock
    assert_eq!(locks.try_flock(file.clone(), 0x3000, true), Ok(()));

    // OFD 1 tries shared -> conflicts
    assert_eq!(
        locks.try_flock(file.clone(), 0x1000, false),
        Err(LINUX_EAGAIN)
    );

    // Release OFD 3
    locks.release_ofd(&file, 0x3000);

    // Now OFD 1 can acquire exclusive
    assert_eq!(locks.try_flock(file.clone(), 0x1000, true), Ok(()));
}

#[test]
fn flock_wait_lease_retires_its_exact_description_after_slot_close() {
    let ids = crate::kernel::ObjectIdRegistry::new();
    let locks = Arc::new(LogicalRecordLocks::default());
    let file = LeaseFileId::Path("/test-flock-wait-retirement".to_owned());
    let held_owner = 0x1000;
    assert_eq!(locks.try_flock(file.clone(), held_owner, true), Ok(()));

    let description = Arc::new(crate::kernel::FileDescription::regular(
        ids.file_description_id().expect("waiter description"),
    ));
    // Model the slot from which the flock continuation was admitted.
    description.retain_fd_ref();
    let lease = description.retain_fd_lease().expect("live waiter lease");
    let waiter_owner = register_logical_lock_retirement(&lease, &locks, file.clone())
        .expect("register terminal retirement");
    let waiter = LogicalFlockWait::new(
        Arc::clone(&locks),
        file.clone(),
        waiter_owner,
        true,
        crate::thread::ThreadId::synthetic_for_tests(4_401),
        carrick_abi::SigBlockMask::NONE,
        lease,
    );

    // Closing the numeric slot does not make the parked operation re-resolve a
    // reused fd; its exact description remains alive through the wait lease.
    description.release_fd_ref();
    assert_eq!(description.fd_ref_count(), 1);
    assert_eq!(waiter.try_acquire(), Err(LINUX_EAGAIN));

    locks.release_ofd(&file, held_owner);
    assert_eq!(waiter.try_acquire(), Ok(()));
    drop(waiter);

    // The continuation lease was the final functional reference, so terminal
    // retirement releases the flock it acquired before a later description can
    // observe the file.
    assert_eq!(locks.try_flock(file, 0x3000, true), Ok(()));
}

#[test]
fn flock_retirement_waits_for_final_duplicate_reference() {
    let ids = crate::kernel::ObjectIdRegistry::new();
    let locks = Arc::new(LogicalRecordLocks::default());
    let file = LeaseFileId::Path("/test-flock-nonfinal-duplicate".to_owned());
    let description = Arc::new(crate::kernel::FileDescription::regular(
        ids.file_description_id().expect("duplicated description"),
    ));
    // Two slots share one open-file description, as dup/fork aliases do.
    description.retain_fd_ref();
    description.retain_fd_ref();
    let lease = description.retain_fd_lease().expect("live duplicate lease");
    let owner = register_logical_lock_retirement(&lease, &locks, file.clone())
        .expect("register terminal retirement");
    assert_eq!(locks.try_flock(file.clone(), owner, true), Ok(()));

    description.release_fd_ref();
    drop(lease);
    assert_eq!(description.fd_ref_count(), 1);
    assert_eq!(
        locks.try_flock(file.clone(), 0x4000, true),
        Err(LINUX_EAGAIN)
    );

    description.release_fd_ref();
    assert_eq!(locks.try_flock(file, 0x4000, true), Ok(()));
}

#[test]
fn terminal_retirement_finalizes_each_logical_lock_registry_once() {
    let ids = crate::kernel::ObjectIdRegistry::new();
    let description = Arc::new(crate::kernel::FileDescription::regular(
        ids.file_description_id().expect("shared description"),
    ));
    description.retain_fd_ref();
    let lease = description.retain_fd_lease().expect("live lease");
    let locks_a = Arc::new(LogicalRecordLocks::default());
    let locks_b = Arc::new(LogicalRecordLocks::default());
    let file = LeaseFileId::Path("/test-flock-two-registries".to_owned());
    let owner_a = register_logical_lock_retirement(&lease, &locks_a, file.clone())
        .expect("register registry a");
    let owner_b = register_logical_lock_retirement(&lease, &locks_b, file.clone())
        .expect("register registry b");
    assert_eq!(owner_a, owner_b, "one open description owns both entries");
    assert_eq!(locks_a.try_flock(file.clone(), owner_a, true), Ok(()));
    assert_eq!(locks_b.try_flock(file.clone(), owner_b, true), Ok(()));

    description.release_fd_ref();
    drop(lease);
    assert_eq!(locks_a.try_flock(file.clone(), 0x5000, true), Ok(()));
    assert_eq!(locks_b.try_flock(file, 0x6000, true), Ok(()));
}

#[test]
fn terminal_retirement_releases_flock_and_ofd_record_locks() {
    let ids = crate::kernel::ObjectIdRegistry::new();
    let locks = Arc::new(LogicalRecordLocks::default());
    let description = Arc::new(crate::kernel::FileDescription::regular(
        ids.file_description_id().expect("lock description"),
    ));
    description.retain_fd_ref();
    let lease = description.retain_fd_lease().expect("live lease");
    let file = LeaseFileId::Path("/test-flock-ofd-retirement".to_owned());
    let owner = register_logical_lock_retirement(&lease, &locks, file.clone())
        .expect("register terminal retirement");
    assert_eq!(locks.try_flock(file.clone(), owner, true), Ok(()));
    let range = LogicalRecordLockRange { start: 0, end: 10 };
    assert_eq!(
        locks.try_set(LogicalRecordLockRequest {
            file: file.clone(),
            owner: LogicalRecordLockOwner::Ofd(owner),
            range,
            write: true,
        }),
        Ok(())
    );

    description.release_fd_ref();
    drop(lease);
    assert_eq!(locks.try_flock(file.clone(), 0x7000, true), Ok(()));
    assert_eq!(
        locks.try_set(LogicalRecordLockRequest {
            file,
            owner: LogicalRecordLockOwner::Ofd(0x7000),
            range,
            write: true,
        }),
        Ok(())
    );
}

#[test]
fn splice_block_captures_output_slot_and_rejects_same_number_reuse() {
    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().expect("context");
    let files = context.resources().files();
    let ids = crate::kernel::ObjectIdRegistry::new();
    let input_number = crate::kernel::FileSlotNumber::for_open_fd(7).expect("fd 7");
    files.install(
        input_number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id().expect("old input description"),
        )),
        false,
    );
    let number = crate::kernel::FileSlotNumber::for_open_fd(8).expect("fd 8");
    files.install(
        number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id().expect("old description"),
        )),
        false,
    );
    let outcome = super::super::resources::with_captured_resources(&context, || {
        dispatcher.complete_wait_fd_authority(
            dispatcher.splice_host_output_wait(8, -1, libc::POLLOUT, None, false),
            &files,
            [7, 8],
        )
    });
    let authorities = match outcome {
        DispatchOutcome::WaitOnFds { fds, .. } => {
            assert_eq!(fds.logical_authorities_for_test().len(), 2);
            fds.logical_authorities_for_test().to_vec()
        }
        other => panic!("expected splice wait, got {other:?}"),
    };
    files.install(
        input_number,
        Arc::new(crate::kernel::FileDescription::regular(
            ids.file_description_id()
                .expect("successor input description"),
        )),
        false,
    );
    assert!(
        authorities
            .iter()
            .any(|authority| !files.validate_slot_authority(*authority)),
        "input reuse invalidates the blocked splice while output stays stable"
    );
}

#[test]
fn threaded_dispatch_synthetic_device_write_routes_without_unhandled_syscall() {
    let mut dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().expect("task context");
    let reporter = CompatReporter::default();
    let registry =
        crate::thread::ThreadRegistry::new(crate::thread::ThreadId::synthetic_for_tests(2200));
    let futex = crate::thread::FutexTable::new();
    let mut memory = LinearMemory::new(0x4000, vec![0u8; 0x1000]);

    const PATH_NULL: u64 = 0x4000;
    const PATH_FULL: u64 = 0x4020;
    const PAYLOAD_ADDR: u64 = 0x4100;
    const PAYLOAD: &[u8] = b"cpython cgi devnull write test";

    memory.write_bytes(PATH_NULL, b"/dev/null\0").unwrap();
    memory.write_bytes(PATH_FULL, b"/dev/full\0").unwrap();
    memory.write_bytes(PAYLOAD_ADDR, PAYLOAD).unwrap();

    let open_null = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                56, // SYS_OPENAT
                SyscallArgs::from([
                    LINUX_AT_FDCWD,
                    PATH_NULL,
                    LINUX_O_WRONLY | LINUX_O_APPEND,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("openat /dev/null");
    let null_fd = match open_null {
        DispatchOutcome::Returned { value } => value,
        other => panic!("expected openat /dev/null to return fd, got {other:?}"),
    };

    let write_null_outcome = dispatcher
        .dispatch_threaded(
            &context,
            SyscallRequest::new(
                64, // SYS_WRITE
                SyscallArgs::from([null_fd as u64, PAYLOAD_ADDR, PAYLOAD.len() as u64, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
            ThreadCtx::new(registry.main_tid(), &registry, &futex),
        )
        .expect("dispatch_threaded write /dev/null");

    assert_eq!(
        write_null_outcome,
        DispatchOutcome::returned_len_or_errno(PAYLOAD.len())
    );

    let open_full = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                56, // SYS_OPENAT
                SyscallArgs::from([LINUX_AT_FDCWD, PATH_FULL, LINUX_O_WRONLY, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("openat /dev/full");
    let full_fd = match open_full {
        DispatchOutcome::Returned { value } => value,
        other => panic!("expected openat /dev/full to return fd, got {other:?}"),
    };

    let write_full_outcome = dispatcher
        .dispatch_threaded(
            &context,
            SyscallRequest::new(
                64, // SYS_WRITE
                SyscallArgs::from([full_fd as u64, PAYLOAD_ADDR, PAYLOAD.len() as u64, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
            ThreadCtx::new(registry.main_tid(), &registry, &futex),
        )
        .expect("dispatch_threaded write /dev/full");

    assert_eq!(write_full_outcome, DispatchOutcome::errno(LINUX_ENOSPC));

    let report = reporter.finish();
    assert!(
        report.unhandled_syscalls.is_empty(),
        "expected no unhandled syscalls, but found: {:?}",
        report.unhandled_syscalls
    );
}

struct TestInMemoryPipe {
    dispatcher: SyscallDispatcher,
    pipe: PipeRef,
    write_fd: i32,
    _read_fd: i32,
}

impl TestInMemoryPipe {
    fn new(pipe_id: u64, capacity: usize) -> Self {
        let dispatcher = SyscallDispatcher::new();
        let pipe = Arc::new(PipeInner::new_connected(pipe_id, capacity));
        let mut read_base = OpenDescriptionBase::new(LINUX_O_RDONLY);
        read_base.set_shared_pipe(Arc::clone(&pipe));
        let mut write_base = OpenDescriptionBase::new(LINUX_O_WRONLY);
        write_base.set_shared_pipe(Arc::clone(&pipe));

        let read_open = OpenFile::from_open_description_with_status_flags(
            Arc::new(RwLock::new(OpenDescription::PipeReader {
                base: read_base,
                pipe: Arc::clone(&pipe),
            })),
            LINUX_O_RDONLY,
            0,
        );
        let write_open = OpenFile::from_open_description_with_status_flags(
            Arc::new(RwLock::new(OpenDescription::PipeWriter {
                base: write_base,
                pipe: Arc::clone(&pipe),
            })),
            LINUX_O_WRONLY,
            0,
        );
        let (_read_fd, write_fd) = dispatcher
            .install_fd_pair_at_or_above(3, read_open, write_open)
            .expect("install in-memory pipe pair");
        Self {
            dispatcher,
            pipe,
            write_fd,
            _read_fd,
        }
    }

    fn fill(&self, bytes: usize) {
        assert_eq!(self.pipe.write_bytes(&vec![0x7f; bytes]), Ok(bytes));
    }

    fn dispatch_vmsplice(&self, payload_len: usize, flags: u64) -> DispatchOutcome {
        const SYS_VMSPLICE: u64 = 75;
        const IOV_ADDR: u64 = 0x1000;
        const PAYLOAD_ADDR: u64 = 0x2000;

        let mut memory = LinearMemory::new(0x1000, vec![0; PAYLOAD_ADDR as usize + payload_len]);
        let iov = LinuxIovec {
            iov_base: PAYLOAD_ADDR,
            iov_len: payload_len as u64,
        };
        write_kernel_struct_raw(&mut memory, IOV_ADDR, &iov).expect("write iovec");
        let payload = vec![0x5au8; payload_len];
        memory
            .write_bytes(PAYLOAD_ADDR, &payload)
            .expect("write payload");

        let reporter = CompatReporter::default();
        self.dispatcher
            .dispatch_normalized(
                &self.dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(
                    SYS_VMSPLICE,
                    SyscallArgs::from([self.write_fd as u64, IOV_ADDR, 1, flags, 0, 0]),
                ),
                &mut memory,
                &reporter,
                None,
            )
            .expect("vmsplice is a claimed syscall")
            .expect("vmsplice must not be a fatal DispatchError")
    }
}

#[test]
fn vmsplice_in_memory_pipe_writer_is_bounded_by_available_capacity() {
    let test_pipe = TestInMemoryPipe::new(1001, 65536);

    // Exact room-selection seam check:
    assert_eq!(
        test_pipe
            .dispatcher
            .splice_pipe_write_room(test_pipe.write_fd),
        Some(65536),
        "in-memory pipe writer must report its available capacity as room"
    );

    // Gather 128 KiB into a 64 KiB pipe: transfers at most available room (64 KiB)
    // and immediately returns a short count rather than blocking.
    let outcome = test_pipe.dispatch_vmsplice(128 * 1024, 0);
    assert_eq!(outcome, DispatchOutcome::Returned { value: 65536 });
    assert_eq!(test_pipe.pipe.buffered_bytes(), 65536);
}

#[test]
fn vmsplice_in_memory_pipe_writer_full_nonblocking_returns_eagain() {
    let test_pipe = TestInMemoryPipe::new(1002, 65536);
    test_pipe.fill(65536);
    assert_eq!(
        test_pipe
            .dispatcher
            .splice_pipe_write_room(test_pipe.write_fd),
        Some(0),
        "full in-memory pipe must report zero room"
    );

    let outcome = test_pipe.dispatch_vmsplice(4096, carrick_abi::LinuxSpliceFlags::NONBLOCK.bits());
    assert_eq!(outcome, DispatchOutcome::errno(LINUX_EAGAIN));
}

#[test]
fn vmsplice_in_memory_pipe_writer_full_blocking_parks_on_write_readiness_pollin() {
    let test_pipe = TestInMemoryPipe::new(1003, 65536);
    test_pipe.fill(65536);
    let write_poll_fd = test_pipe
        .pipe
        .write_poll_fd()
        .expect("pipe must have write poll fd")
        .raw();

    assert_eq!(
        test_pipe
            .dispatcher
            .splice_pipe_write_room(test_pipe.write_fd),
        Some(0),
        "full in-memory pipe must report zero room"
    );

    let outcome = test_pipe.dispatch_vmsplice(4096, 0);
    let DispatchOutcome::WaitOnFds {
        fds,
        timeout,
        sig_mask,
        completion,
    } = outcome
    else {
        panic!("expected blocking vmsplice on full pipe to park on WaitOnFds, got {outcome:?}");
    };

    assert_eq!(timeout, None);
    assert_eq!(
        completion,
        FdWaitCompletion::Fd {
            on_timeout: LINUX_EAGAIN.guest_retval()
        }
    );
    assert_eq!(sig_mask, carrick_abi::WaitSigMask::NONE);
    assert_eq!(
        fds.first(),
        Some((write_poll_fd, libc::POLLIN)),
        "full pipe must park on write_poll_fd with POLLIN"
    );

    // Verify readiness pipe state: full pipe is not readable (no byte in readiness pipe)
    let mut poll_fd_struct = libc::pollfd {
        fd: write_poll_fd,
        events: libc::POLLIN,
        revents: 0,
    };
    assert_eq!(unsafe { libc::poll(&mut poll_fd_struct, 1, 0) }, 0);

    // Free PIPE_BUF bytes from reader; readiness pipe must now be signaled
    let PipeDrain::Bytes(drained) = take_pipe_bytes(&test_pipe.pipe, PIPE_BUF) else {
        panic!("drain pipe bytes");
    };
    assert_eq!(drained.len(), PIPE_BUF);
    drained.commit(PIPE_BUF);

    let ready_after_drain = unsafe { libc::poll(&mut poll_fd_struct, 1, 0) };
    assert_eq!(
        ready_after_drain, 1,
        "pipe must become write-ready after reader drains PIPE_BUF"
    );
    assert_ne!(poll_fd_struct.revents & libc::POLLIN, 0);
}

#[test]
fn serial_host_el1_ipc_splice_endpoint_survives_final_slot_close() {
    let pair = TestPipePair::new(65536, 65536);
    pair.fill_in(b"retained");
    let (endpoint, _) = pair
        .dispatcher
        .fs_view()
        .pipe_reader(pair.in_read_fd)
        .unwrap();
    pair.dispatcher
        .close_fd_for_internal_rollback(pair.in_read_fd);
    pair.dispatcher
        .close_fd_for_internal_rollback(pair.in_write_fd);
    assert!(
        !pair.in_pipe.is_retired(),
        "captured transfer retains its exact endpoint"
    );
    let mut bytes = [0; 8];
    assert_eq!(
        pipe::read_pipe_bytes(
            &mut bytes,
            &endpoint,
            0,
            crate::thread::ThreadId::synthetic_for_tests(1)
        ),
        Ok(8)
    );
    assert_eq!(&bytes, b"retained");
    drop(endpoint);
    assert!(
        pair.in_pipe.is_retired(),
        "observation alone does not retain the endpoint"
    );
}

struct TestPipePair {
    dispatcher: SyscallDispatcher,
    in_pipe: PipeRef,
    in_read_fd: i32,
    #[allow(dead_code)]
    in_write_fd: i32,
    out_pipe: PipeRef,
    #[allow(dead_code)]
    out_read_fd: i32,
    out_write_fd: i32,
}

impl TestPipePair {
    fn new(in_cap: usize, out_cap: usize) -> Self {
        Self::with_flags(in_cap, 0, out_cap, 0)
    }

    fn with_flags(in_cap: usize, in_flags: u64, out_cap: usize, out_flags: u64) -> Self {
        let dispatcher = SyscallDispatcher::new();
        let in_pipe = Arc::new(PipeInner::new(2001, in_cap));
        let out_pipe = Arc::new(PipeInner::new(2002, out_cap));

        let make_pair = |pipe: &PipeRef, r_flags, w_flags| {
            let desc = |flags, is_reader| {
                let mut base = OpenDescriptionBase::new(flags);
                base.set_shared_pipe(Arc::clone(pipe));
                let d = if is_reader {
                    OpenDescription::PipeReader {
                        base,
                        pipe: Arc::clone(pipe),
                    }
                } else {
                    OpenDescription::PipeWriter {
                        base,
                        pipe: Arc::clone(pipe),
                    }
                };
                OpenFile::from_open_description_with_status_flags(
                    Arc::new(RwLock::new(d)),
                    flags,
                    0,
                )
            };
            dispatcher
                .install_fd_pair_at_or_above(
                    3,
                    desc(LINUX_O_RDONLY | r_flags, true),
                    desc(LINUX_O_WRONLY | w_flags, false),
                )
                .expect("install pipe")
        };

        let (in_read_fd, in_write_fd) = make_pair(&in_pipe, in_flags, 0);
        let (out_read_fd, out_write_fd) = make_pair(&out_pipe, 0, out_flags);
        Self {
            dispatcher,
            in_pipe,
            in_read_fd,
            in_write_fd,
            out_pipe,
            out_read_fd,
            out_write_fd,
        }
    }

    fn fill_in(&self, bytes: &[u8]) {
        assert_eq!(self.in_pipe.write_bytes(bytes), Ok(bytes.len()));
    }

    fn fill_out(&self, bytes: usize) {
        assert_eq!(self.out_pipe.write_bytes(&vec![0x7f; bytes]), Ok(bytes));
    }

    fn dispatch_tee(&self, in_fd: i32, out_fd: i32, len: u64, flags: u64) -> DispatchOutcome {
        let mut mem = LinearMemory::new(0x1000, vec![0; 0x1000]);
        let rep = CompatReporter::default();
        let args = SyscallArgs::from([in_fd as u64, out_fd as u64, len, flags, 0, 0]);
        self.dispatcher
            .dispatch_normalized(
                &self.dispatcher.capture_one_task_context().unwrap(),
                SyscallRequest::new(77, args),
                &mut mem,
                &rep,
                None,
            )
            .expect("tee claimed")
            .expect("tee outcome")
    }
}

fn assert_wait_on(outcome: DispatchOutcome, expected_fd: i32, events: i16) {
    match outcome {
        DispatchOutcome::WaitOnFds {
            fds,
            timeout,
            sig_mask,
            completion,
        } => {
            assert_eq!(timeout, None);
            assert_eq!(
                completion,
                FdWaitCompletion::Fd {
                    on_timeout: LINUX_EAGAIN.guest_retval()
                }
            );
            assert_eq!(sig_mask, carrick_abi::WaitSigMask::NONE);
            assert_eq!(fds.first(), Some((expected_fd, events)));
        }
        other => panic!("expected WaitOnFds for fd {expected_fd}, got {other:?}"),
    }
}

#[test]
fn tee_in_memory_basic_non_consuming_copy() {
    let pair = TestPipePair::new(65536, 65536);
    let payload: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    pair.fill_in(&payload);

    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, 0),
        DispatchOutcome::Returned { value: 1024 }
    );

    let tid = crate::thread::ThreadId::synthetic_for_tests(10);
    let mut dest_buf = vec![0u8; 1024];
    assert_eq!(
        read_pipe_bytes(&mut dest_buf, &pair.out_pipe, 0, tid),
        Ok(1024)
    );
    assert_eq!(dest_buf, payload);

    let mut src_buf = vec![0u8; 1024];
    assert_eq!(
        read_pipe_bytes(&mut src_buf, &pair.in_pipe, 0, tid),
        Ok(1024)
    );
    assert_eq!(src_buf, payload);

    // Zero-length returns 0
    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 0, 0),
        DispatchOutcome::Returned { value: 0 }
    );

    // Short transfer bounded by available room
    let small_pair = TestPipePair::new(65536, 4096);
    small_pair.fill_in(&vec![0x33u8; 4096]);
    small_pair.fill_out(3072);
    assert_eq!(
        small_pair.dispatch_tee(small_pair.in_read_fd, small_pair.out_write_fd, 4096, 0),
        DispatchOutcome::Returned { value: 1024 }
    );
    assert_eq!(small_pair.out_pipe.buffered_bytes(), 4096);
    assert_eq!(small_pair.in_pipe.buffered_bytes(), 4096);
}

#[test]
fn tee_in_memory_validation_and_same_pipe_precedence() {
    let pair = TestPipePair::new(65536, 65536);
    pair.fill_in(&[0x11; 512]);

    assert_eq!(
        pipe::tee_in_memory_pipes(&pair.in_pipe, &pair.in_pipe, 1024),
        pipe::InMemoryTeeOutcome::SamePipe
    );
    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.in_write_fd, 1024, 0),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.in_read_fd, 1024, 0),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 512, 0xdead_beef),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_read_fd, 512, 0),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    assert_eq!(
        pair.dispatch_tee(pair.in_write_fd, pair.out_write_fd, 512, 0),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
}

#[test]
fn tee_in_memory_empty_source_backpressure_and_eof() {
    let pair = TestPipePair::new(65536, 65536);
    let in_poll_fd = pair.in_pipe.read_poll_fd().expect("poll fd").raw();
    let nb_flags = carrick_abi::LinuxSpliceFlags::NONBLOCK.bits();

    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, nb_flags),
        DispatchOutcome::errno(LINUX_EAGAIN)
    );
    assert_wait_on(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, 0),
        in_poll_fd,
        libc::POLLIN,
    );

    // O_NONBLOCK on descriptor
    let nb_pair = TestPipePair::with_flags(65536, LINUX_O_NONBLOCK, 65536, 0);
    assert_eq!(
        nb_pair.dispatch_tee(nb_pair.in_read_fd, nb_pair.out_write_fd, 1024, 0),
        DispatchOutcome::errno(LINUX_EAGAIN)
    );

    // EOF: writers = 0
    pair.dispatcher
        .close_fd_for_internal_rollback(pair.in_write_fd);
    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, 0),
        DispatchOutcome::Returned { value: 0 }
    );
}

#[test]
fn tee_in_memory_full_destination_backpressure() {
    let pair = TestPipePair::new(65536, 65536);
    pair.fill_in(&[0xaa; 1024]);
    pair.fill_out(65536);
    let out_poll_fd = pair.out_pipe.write_poll_fd().expect("poll fd").raw();
    let nb_flags = carrick_abi::LinuxSpliceFlags::NONBLOCK.bits();

    assert_eq!(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, nb_flags),
        DispatchOutcome::errno(LINUX_EAGAIN)
    );
    assert_wait_on(
        pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, 0),
        out_poll_fd,
        libc::POLLIN,
    );

    // O_NONBLOCK on destination writer
    let nb_pair = TestPipePair::with_flags(65536, 0, 65536, LINUX_O_NONBLOCK);
    nb_pair.fill_in(&[0xaa; 1024]);
    nb_pair.fill_out(65536);
    assert_eq!(
        nb_pair.dispatch_tee(nb_pair.in_read_fd, nb_pair.out_write_fd, 1024, 0),
        DispatchOutcome::errno(LINUX_EAGAIN)
    );
}

#[test]
fn tee_in_memory_destination_reader_closed_epipe_and_sigpipe() {
    let pair = TestPipePair::new(65536, 65536);
    // Destination readers = 0 wins even when source is empty (precedence)
    pair.dispatcher
        .close_fd_for_internal_rollback(pair.out_read_fd);

    let ctx = pair.dispatcher.capture_one_task_context().unwrap();
    let outcome = pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, 0);
    assert_eq!(outcome, DispatchOutcome::errno(LINUX_EPIPE));
    assert!(
        ctx.thread()
            .signal_state()
            .pending()
            .contains(carrick_abi::LINUX_SIGPIPE),
        "EPIPE must raise pending SIGPIPE"
    );

    // When SIGPIPE is ignored (SIG_IGN), EPIPE is still returned but no signal is queued
    let mut ign = LinuxSigaction::empty();
    ign.sa_handler = carrick_abi::LINUX_SIG_IGN;
    let sigpipe =
        crate::kernel::LinuxSignal::for_signal_number(carrick_abi::LINUX_SIGPIPE).unwrap();
    ctx.shared().sighand().install_action(sigpipe, ign);
    ctx.thread()
        .update_signal_state(|s| s.replace_pending_entries(&[]));

    let outcome_ign = pair.dispatch_tee(pair.in_read_fd, pair.out_write_fd, 1024, 0);
    assert_eq!(outcome_ign, DispatchOutcome::errno(LINUX_EPIPE));
    assert!(
        !ctx.thread()
            .signal_state()
            .pending()
            .contains(carrick_abi::LINUX_SIGPIPE),
        "SIG_IGN must suppress queuing SIGPIPE"
    );
}

#[test]
fn pipe_end_direction_matrix_and_fd_lifecycle_closure() {
    let pair = TestPipePair::new(65536, 65536);
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x10000]);
    let reporter = CompatReporter::default();
    let ctx = pair.dispatcher.capture_one_task_context().unwrap();

    const BUF_ADDR: u64 = 0x2000;
    const IOV_ADDR: u64 = 0x3000;
    let iov = LinuxIovec {
        iov_base: BUF_ADDR,
        iov_len: 16,
    };
    write_kernel_struct_raw(&mut memory, IOV_ADDR, &iov).expect("write iov");
    memory
        .write_bytes(BUF_ADDR, b"0123456789abcdef")
        .expect("write buf");

    let dispatch_call =
        |dispatcher: &SyscallDispatcher, nr: u64, args: [u64; 6], mem: &mut LinearMemory| {
            dispatcher
                .dispatch_normalized(
                    &ctx,
                    SyscallRequest::new(nr, SyscallArgs::from(args)),
                    mem,
                    &reporter,
                    None,
                )
                .expect("claimed")
                .expect("outcome")
        };

    // 1. Read-family operations on PipeWriter return EBADF
    let w_fd = pair.in_write_fd as u64;
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            63,
            [w_fd, BUF_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_EBADF),
        "read on pipe write end must return EBADF"
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            65,
            [w_fd, IOV_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_EBADF),
        "readv on pipe write end must return EBADF"
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            67,
            [w_fd, BUF_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE),
        "pread64 on pipe write end must return ESPIPE"
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            69,
            [w_fd, IOV_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE),
        "preadv on pipe write end must return ESPIPE"
    );

    // 2. Write-family operations on PipeReader:
    // non-positional write/writev return EBADF; positional pwrite64/pwritev return ESPIPE
    let r_fd = pair.in_read_fd as u64;
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            64,
            [r_fd, BUF_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_EBADF),
        "write on pipe read end must return EBADF"
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            66,
            [r_fd, IOV_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_EBADF),
        "writev on pipe read end must return EBADF"
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            68,
            [r_fd, BUF_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE),
        "pwrite64 on pipe read end must return ESPIPE"
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            70,
            [r_fd, IOV_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE),
        "pwritev on pipe read end must return ESPIPE"
    );

    // 3. Correct directions succeed
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            64,
            [w_fd, BUF_ADDR, 5, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::Returned { value: 5 }
    );
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            63,
            [r_fd, BUF_ADDR, 5, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::Returned { value: 5 }
    );

    // 4. Dup preserves direction and descriptor identity
    let dup_read = dispatch_call(&pair.dispatcher, 23, [r_fd, 0, 0, 0, 0, 0], &mut memory);
    let dup_read_fd = match dup_read {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("expected dup read fd, got {other:?}"),
    };
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            64,
            [dup_read_fd, BUF_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_EBADF),
        "write on duplicated read end must return EBADF"
    );

    let dup_write = dispatch_call(&pair.dispatcher, 23, [w_fd, 0, 0, 0, 0, 0], &mut memory);
    let dup_write_fd = match dup_write {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("expected dup write fd, got {other:?}"),
    };
    assert_eq!(
        dispatch_call(
            &pair.dispatcher,
            63,
            [dup_write_fd, BUF_ADDR, 1, 0, 0, 0],
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_EBADF),
        "read on duplicated write end must return EBADF"
    );

    // 5. Bidirectional HostPipe (e.g. O_RDWR FIFO or pty) permits both directions
    let mut host_fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(host_fds.as_mut_ptr()) }, 0);
    unsafe { libc::close(host_fds[1]) };
    let pty_desc = OpenDescription::HostPipe {
        base: OpenDescriptionBase::new(carrick_abi::LINUX_O_RDWR),
        host_fd: HostFdRef::new(host_fds[0]),
        is_read_end: false,
        pipe_id: 9999,
        pty: None,
        bidirectional: true,
        write_kind: HostWriteKind::PipeLike,
        stdio_stream: None,
    };
    let bi_fd = pair
        .dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(pty_desc)),
                LINUX_O_RDWR,
                0,
            ),
        )
        .expect("install bidirectional pipe");
    let bi_file = pair.dispatcher.open_file(bi_fd).expect("open file");
    assert!(matches!(
        crate::kernel::FileDescription::inspect(&bi_file.description).as_deref(),
        Some(OpenDescription::HostPipe {
            bidirectional: true,
            ..
        })
    ));
}

#[test]
fn dispatch_threaded_pipe_reader_write_shared_ebadf_not_enosys() {
    let pair = TestPipePair::new(65536, 65536);
    let context = pair
        .dispatcher
        .capture_one_task_context()
        .expect("task context");
    let reporter = CompatReporter::default();
    let registry =
        crate::thread::ThreadRegistry::new(crate::thread::ThreadId::synthetic_for_tests(2300));
    let futex = crate::thread::FutexTable::new();
    let mut memory = LinearMemory::new(0x4000, vec![0u8; 0x1000]);

    const PAYLOAD_ADDR: u64 = 0x4100;
    const PAYLOAD: &[u8] = b"test payload";
    memory.write_bytes(PAYLOAD_ADDR, PAYLOAD).unwrap();

    // 1. write on PipeReader must be admitted to the shared path (via write_shared_supported)
    //    and return EBADF directly, rather than falling through to unhandled syscall (ENOSYS).
    let write_reader_outcome = pair
        .dispatcher
        .dispatch_threaded(
            &context,
            SyscallRequest::new(
                64, // SYS_WRITE
                SyscallArgs::from([
                    pair.in_read_fd as u64,
                    PAYLOAD_ADDR,
                    PAYLOAD.len() as u64,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
            ThreadCtx::new(registry.main_tid(), &registry, &futex),
        )
        .expect("dispatch_threaded write on pipe read end");

    assert_eq!(
        write_reader_outcome,
        DispatchOutcome::errno(LINUX_EBADF),
        "write on pipe reader in dispatch_threaded must return EBADF"
    );

    // 2. read on PipeWriter via dispatch_threaded returns EBADF
    let read_writer_outcome = pair
        .dispatcher
        .dispatch_threaded(
            &context,
            SyscallRequest::new(
                63, // SYS_READ
                SyscallArgs::from([
                    pair.in_write_fd as u64,
                    PAYLOAD_ADDR,
                    PAYLOAD.len() as u64,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
            ThreadCtx::new(registry.main_tid(), &registry, &futex),
        )
        .expect("dispatch_threaded read on pipe write end");

    assert_eq!(
        read_writer_outcome,
        DispatchOutcome::errno(LINUX_EBADF),
        "read on pipe writer in dispatch_threaded must return EBADF"
    );

    // 3. Normal write on PipeWriter and read on PipeReader succeed
    let write_writer_outcome = pair
        .dispatcher
        .dispatch_threaded(
            &context,
            SyscallRequest::new(
                64, // SYS_WRITE
                SyscallArgs::from([
                    pair.in_write_fd as u64,
                    PAYLOAD_ADDR,
                    PAYLOAD.len() as u64,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
            ThreadCtx::new(registry.main_tid(), &registry, &futex),
        )
        .expect("dispatch_threaded write on pipe write end");

    assert_eq!(
        write_writer_outcome,
        DispatchOutcome::returned_len_or_errno(PAYLOAD.len())
    );

    let read_reader_outcome = pair
        .dispatcher
        .dispatch_threaded(
            &context,
            SyscallRequest::new(
                63, // SYS_READ
                SyscallArgs::from([
                    pair.in_read_fd as u64,
                    PAYLOAD_ADDR,
                    PAYLOAD.len() as u64,
                    0,
                    0,
                    0,
                ]),
            ),
            &mut memory,
            &reporter,
            ThreadCtx::new(registry.main_tid(), &registry, &futex),
        )
        .expect("dispatch_threaded read on pipe read end");

    assert_eq!(
        read_reader_outcome,
        DispatchOutcome::returned_len_or_errno(PAYLOAD.len())
    );

    let report = reporter.finish();
    assert!(
        report.unhandled_syscalls.is_empty(),
        "dispatch_threaded pipe read/write must not generate unhandled syscall events: {:?}",
        report.unhandled_syscalls
    );
}

#[test]
fn non_pipe_access_mode_readv_writev_and_splice_precedence() {
    let mut pair = TestPipePair::new(65536, 65536);
    let ctx = pair
        .dispatcher
        .capture_one_task_context()
        .expect("task context");
    let reporter = CompatReporter::default();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x10000]);

    const BUF_ADDR: u64 = 0x2000;
    const IOV_ADDR: u64 = 0x3000;
    let iov = LinuxIovec {
        iov_base: BUF_ADDR,
        iov_len: 8,
    };
    write_kernel_struct_raw(&mut memory, IOV_ADDR, &iov).expect("write iov");
    memory
        .write_bytes(BUF_ADDR, b"01234567")
        .expect("write buf");

    // 1. In-memory SyntheticFile opened O_WRONLY: readv returns EBADF
    let wr_file_desc = OpenDescription::SyntheticFile {
        base: OpenDescriptionBase::new(carrick_abi::LINUX_O_WRONLY),
        path: "/tmp/test-wronly".to_string(),
        contents: vec![1, 2, 3, 4],
        offset: 0,
        origin: carrick_vfs::SyntheticOrigin::Blob,
    };
    let wr_fd = pair
        .dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(wr_file_desc)),
                carrick_abi::LINUX_O_WRONLY,
                0,
            ),
        )
        .expect("install wronly file");

    assert_eq!(
        pair.dispatcher
            .dispatch(
                &ctx,
                SyscallRequest::new(65, SyscallArgs::from([wr_fd as u64, IOV_ADDR, 1, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EBADF),
        "readv on O_WRONLY in-memory file must return EBADF"
    );

    // 2. splice_source_not_readable returns true on O_WRONLY file and yields EBADF on splice(76)
    assert!(pair.dispatcher.splice_source_not_readable(wr_fd));
    assert_eq!(
        pair.dispatcher
            .dispatch(
                &ctx,
                SyscallRequest::new(
                    76, // SYS_SPLICE
                    SyscallArgs::from([wr_fd as u64, 0, pair.in_write_fd as u64, 0, 4, 0])
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EBADF),
        "splice with O_WRONLY source must return EBADF"
    );

    // 3. Directory description: writev returns EBADF (restoring base behavior)
    let dir_desc = OpenDescription::Directory {
        base: OpenDescriptionBase::new(carrick_abi::LINUX_O_RDONLY),
        path: "/tmp/dir".to_string(),
        metadata: RootFsMetadata {
            path: std::path::PathBuf::from("/tmp/dir"),
            kind: carrick_vfs::rootfs::RootFsEntryKind::Directory,
            mode: 0o755,
            size: 0,
        },
        listing: DirListing::Pending,
        offset: 0,
        trusted_host_dir: None,
    };
    let dir_fd = pair
        .dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(dir_desc)),
                LINUX_O_RDONLY,
                0,
            ),
        )
        .expect("install directory fd");

    assert_eq!(
        pair.dispatcher
            .dispatch(
                &ctx,
                SyscallRequest::new(66, SyscallArgs::from([dir_fd as u64, IOV_ADDR, 1, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EBADF),
        "writev on directory descriptor must return EBADF"
    );
}

#[test]
fn cross_mount_rename_and_link_boundary_semantics() {
    use carrick_vfs::{EntryKind, Metadata, Vfs, VfsError};
    use std::sync::atomic::{AtomicBool, Ordering};

    struct TestMountVfs {
        name: &'static str,
        renamed: Arc<AtomicBool>,
        linked: Arc<AtomicBool>,
    }

    impl Vfs for TestMountVfs {
        fn name(&self) -> &'static str {
            self.name
        }

        fn lookup(&self, path: &str) -> Result<Metadata, VfsError> {
            if path.contains("file.txt") {
                Ok(Metadata {
                    kind: EntryKind::File,
                    mode: 0o644,
                    size: 10,
                    uid: 0,
                    gid: 0,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                })
            } else {
                Err(LINUX_ENOENT)
            }
        }

        fn rename(&self, _from: &str, _to: &str) -> Result<(), LinuxErrno> {
            self.renamed.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn link(&self, _src: &str, _dst: &str) -> Result<(), LinuxErrno> {
            self.linked.store(true, Ordering::SeqCst);
            Ok(())
        }
    }

    let backend = carrick_vfs::fs_backend::MemoryBackend::new();
    backend
        .set_file_contents("/rootfs_file.txt", b"payload".to_vec())
        .unwrap();
    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));

    let mount1_renamed = Arc::new(AtomicBool::new(false));
    let mount1_linked = Arc::new(AtomicBool::new(false));
    dispatcher.register_mount(
        "/data1",
        Box::new(TestMountVfs {
            name: "mount1",
            renamed: Arc::clone(&mount1_renamed),
            linked: Arc::clone(&mount1_linked),
        }),
    );

    let mount2_renamed = Arc::new(AtomicBool::new(false));
    let mount2_linked = Arc::new(AtomicBool::new(false));
    dispatcher.register_mount(
        "/data2",
        Box::new(TestMountVfs {
            name: "mount2",
            renamed: Arc::clone(&mount2_renamed),
            linked: Arc::clone(&mount2_linked),
        }),
    );

    let ctx = dispatcher.capture_one_task_context().unwrap();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);

    memory.write_bytes(0x4000, b"/data1/file.txt\0").unwrap();
    memory.write_bytes(0x4040, b"/rootfs_file.txt\0").unwrap();
    memory.write_bytes(0x4080, b"/data2/file.txt\0").unwrap();
    memory.write_bytes(0x40c0, b"/data1/renamed.txt\0").unwrap();
    memory.write_bytes(0x4100, b"/data1/linked.txt\0").unwrap();
    memory.write_bytes(0x4140, b"/rootfs_link.txt\0").unwrap();
    memory
        .write_bytes(0x4180, b"/data1/cross_link.txt\0")
        .unwrap();
    memory
        .write_bytes(0x41c0, b"/data2/cross_link.txt\0")
        .unwrap();

    // 1. Rename mount1 -> rootfs: EXDEV
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                38, // SYS_RENAMEAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4040, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));

    // 2. Rename rootfs -> mount1: EXDEV
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                38, // SYS_RENAMEAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4040, LINUX_AT_FDCWD, 0x4000, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));

    // 3. Rename mount1 -> mount2: EXDEV
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                38, // SYS_RENAMEAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4080, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));

    // 4. Rename within mount1 (mount1 -> mount1): Success (0)
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                38, // SYS_RENAMEAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x40c0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::Returned { value: 0 });
    assert!(mount1_renamed.load(Ordering::SeqCst));

    // 5. Link mount1 -> rootfs: EXDEV
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                37, // SYS_LINKAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4140, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));

    // 6. Link rootfs -> mount1: EXDEV
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                37, // SYS_LINKAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4040, LINUX_AT_FDCWD, 0x4180, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));

    // 7. Link mount1 -> mount2: EXDEV
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                37, // SYS_LINKAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x41c0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::errno(crate::linux_abi::LINUX_EXDEV));

    // 8. Link within mount1 (mount1 -> mount1): Success (0)
    let res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                37, // SYS_LINKAT
                SyscallArgs::from([LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x4100, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(res, DispatchOutcome::Returned { value: 0 });
    assert!(mount1_linked.load(Ordering::SeqCst));
}

#[test]
fn fcntl_pipe_set_capacity_routes_through_canonical_authority() {
    let mut rig = SpliceTestRig::new(0x10000);
    rig.dispatcher
        .activate_file_authority(rig.dispatcher.captured_file_table())
        .expect("activate authority");
    let (read_fd, write_fd) = rig.pipe2(0x4200);

    // Initial capacity is default (65536)
    let get_res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [read_fd, LINUX_F_GETPIPE_SZ, 0, 0, 0, 0],
    );
    assert_eq!(get_res, DispatchOutcome::Returned { value: 65536 });

    // Resize to 131072
    let set_res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [read_fd, LINUX_F_SETPIPE_SZ, 131072, 0, 0, 0],
    );
    assert_eq!(set_res, DispatchOutcome::Returned { value: 131072 });

    // Both reader and writer ends reflect the new capacity
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [read_fd, LINUX_F_GETPIPE_SZ, 0, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 131072 }
    );
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [write_fd, LINUX_F_GETPIPE_SZ, 0, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 131072 }
    );
}

#[test]
fn serial_host_el1_ipc_pipe_capacity_admission_matches_shared_rounding() {
    let mut rig = SpliceTestRig::new(0x10000);
    rig.dispatcher
        .activate_file_authority(rig.dispatcher.captured_file_table())
        .expect("activate authority");
    let (read_fd, write_fd) = rig.pipe2(0x4200);

    // Admission and the shared record must use the same power-of-two size.
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [read_fd, LINUX_F_SETPIPE_SZ, 12288, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 16384 }
    );
    for fd in [read_fd, write_fd] {
        assert_eq!(
            rig.run(
                SpliceTestRig::SYS_FCNTL,
                [fd, LINUX_F_GETPIPE_SZ, 0, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 16384 }
        );
    }
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [read_fd, LINUX_F_SETPIPE_SZ, 1024 * 1024 + 1, 0, 0, 0],
        ),
        DispatchOutcome::errno(LINUX_EPERM)
    );
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [read_fd, LINUX_F_GETPIPE_SZ, 0, 0, 0, 0],
        ),
        DispatchOutcome::Returned { value: 16384 }
    );
}

#[test]
fn fcntl_pipe_set_capacity_semantic_errors() {
    let mut rig = SpliceTestRig::new(0x10000);
    rig.dispatcher
        .activate_file_authority(rig.dispatcher.captured_file_table())
        .expect("activate authority");
    let (read_fd, write_fd) = rig.pipe2(0x4200);

    // Valid pipe: request > i32::MAX returns EINVAL
    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [read_fd, LINUX_F_SETPIPE_SZ, (i32::MAX as u64) + 1, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EINVAL));

    // Valid pipe: request > 1 MiB returns EPERM
    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [read_fd, LINUX_F_SETPIPE_SZ, 1024 * 1024 + 4096, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EPERM));

    // Valid pipe: write data to pipe then try to shrink below queued bytes -> EBUSY
    rig.memory.write_bytes(0x5000, &[0x42; 8192]).unwrap();
    let write_res = rig.run(SpliceTestRig::SYS_WRITE, [write_fd, 0x5000, 8192, 0, 0, 0]);
    assert_eq!(write_res, DispatchOutcome::Returned { value: 8192 });

    // Shrinking to 4096 (< 8192 queued) returns EBUSY
    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [read_fd, LINUX_F_SETPIPE_SZ, 4096, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBUSY));

    // Invalid / closed fd returns EBADF regardless of size argument (Linux error precedence)
    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [99, LINUX_F_SETPIPE_SZ, 65536, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBADF));

    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [99, LINUX_F_SETPIPE_SZ, (i32::MAX as u64) + 1, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBADF));

    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [99, LINUX_F_SETPIPE_SZ, 1024 * 1024 + 4096, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBADF));

    // Non-pipe open fd (regular /proc file) returns EBADF regardless of size argument
    let file_fd = rig.open(0x6000, b"/proc/version\0", LINUX_O_RDONLY);
    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [file_fd, LINUX_F_SETPIPE_SZ, 65536, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBADF));

    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [file_fd, LINUX_F_SETPIPE_SZ, (i32::MAX as u64) + 1, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBADF));

    let res = rig.run(
        SpliceTestRig::SYS_FCNTL,
        [file_fd, LINUX_F_SETPIPE_SZ, 1024 * 1024 + 4096, 0, 0, 0],
    );
    assert_eq!(res, DispatchOutcome::errno(LINUX_EBADF));
}

#[test]
fn fcntl_pipe_set_capacity_preserves_authority_fatal_without_direct_fallback() {
    let mut rig = SpliceTestRig::new(0x10000);
    // Deliberately do NOT activate FileAuthority on the dispatcher
    let (read_fd, _write_fd) = rig.pipe2(0x4200);

    let ctx = rig.dispatcher.capture_one_task_context().unwrap();
    let res = rig.dispatcher.dispatch(
        &ctx,
        SyscallRequest::new(
            SpliceTestRig::SYS_FCNTL,
            SyscallArgs::from([read_fd, LINUX_F_SETPIPE_SZ, 131072, 0, 0, 0]),
        ),
        &mut rig.memory,
        &rig.reporter,
    );

    // Authority is unavailable -> fatal error, NOT lowered to errno, and no direct mutation
    assert!(matches!(
        res,
        Err(DispatchError::FileAuthorityFatal(
            crate::file_authority::AuthorityFatal::TransportUnavailable
        ))
    ));
}

#[test]
fn fcntl_pipe_host_pipe_accounting_and_set_capacity() {
    let mut host_fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(host_fds.as_mut_ptr()) }, 0);

    let mut dispatcher = SyscallDispatcher::new();
    let root_table = dispatcher.captured_file_table();
    dispatcher
        .activate_file_authority(Arc::clone(&root_table))
        .expect("activate authority");

    let read_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[0]),
            is_read_end: true,
            pipe_id: 1042,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_RDONLY,
        0,
    );
    let write_open = OpenFile::from_open_description_with_status_flags(
        Arc::new(RwLock::new(OpenDescription::HostPipe {
            host_fd: HostFdRef::new(host_fds[1]),
            is_read_end: false,
            pipe_id: 1042,
            base: OpenDescriptionBase::new(0),
            pty: None,
            bidirectional: false,
            write_kind: HostWriteKind::PipeLike,
            stdio_stream: None,
        })),
        LINUX_O_WRONLY,
        0,
    );
    let (read_fd, _write_fd) = dispatcher
        .install_fd_pair_at_or_above(3, read_open, write_open)
        .expect("install host pipe pair");

    let mut memory = LinearMemory::new(0x10000, vec![0u8; 0x1000]);
    let reporter = CompatReporter::default();
    let ctx = dispatcher.capture_one_task_context().unwrap();

    let resize_res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                25,
                SyscallArgs::from([read_fd as u64, LINUX_F_SETPIPE_SZ, 131072, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("fcntl dispatch");
    assert_eq!(resize_res, DispatchOutcome::Returned { value: 131072 });

    let get_res = dispatcher
        .dispatch(
            &ctx,
            SyscallRequest::new(
                25,
                SyscallArgs::from([read_fd as u64, LINUX_F_GETPIPE_SZ, 0, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .expect("fcntl get");
    assert_eq!(get_res, DispatchOutcome::Returned { value: 131072 });
}

/// `select(2)` on an in-memory pipe must count BOTH ends: after one byte is
/// written the read end is readable and the write end still writable, so
/// `select(r in readfds, w in writefds)` returns 2 (LTP `select01` "system
/// pipe"). The write end's host poll target is the pipe's readiness pipe,
/// whose READ end is what becomes readable when the guest side is writable;
/// polling that host fd for `POLLOUT` never fires and dropped the count to 1.
#[test]
fn pselect6_counts_in_memory_pipe_write_end_writable() {
    const SYS_PSELECT6: u64 = 72;
    let mut rig = SpliceTestRig::new(0x10000);
    let (read_fd, write_fd) = rig.pipe2(0x4200);
    rig.memory.write_bytes(0x5000, b"x").unwrap();
    assert_eq!(
        rig.run(SpliceTestRig::SYS_WRITE, [write_fd, 0x5000, 1, 0, 0, 0]),
        DispatchOutcome::Returned { value: 1 },
    );

    let readfds_addr = 0x6000u64;
    let writefds_addr = 0x6100u64;
    let timeout_addr = 0x6200u64;
    let mut set = [0u8; 128];
    set[(read_fd / 8) as usize] |= 1 << (read_fd % 8);
    rig.memory.write_bytes(readfds_addr, &set).unwrap();
    let mut set = [0u8; 128];
    set[(write_fd / 8) as usize] |= 1 << (write_fd % 8);
    rig.memory.write_bytes(writefds_addr, &set).unwrap();
    // struct timespec { 0, 100 ms }: the same non-zero budget select01 uses,
    // so a wrong answer cannot hide behind the timeout-0 short circuit.
    let mut ts = [0u8; 16];
    ts[8..16].copy_from_slice(&100_000_000i64.to_ne_bytes());
    rig.memory.write_bytes(timeout_addr, &ts).unwrap();

    let nfds = read_fd.max(write_fd) + 1;
    assert_eq!(
        rig.run(
            SYS_PSELECT6,
            [nfds, readfds_addr, writefds_addr, 0, timeout_addr, 0]
        ),
        DispatchOutcome::Returned { value: 2 },
    );
    let readfds = rig.memory.read_bytes(readfds_addr, 128).unwrap();
    assert_ne!(
        readfds[(read_fd / 8) as usize] & (1 << (read_fd % 8)),
        0,
        "read end must be reported readable"
    );
    let writefds = rig.memory.read_bytes(writefds_addr, 128).unwrap();
    assert_ne!(
        writefds[(write_fd / 8) as usize] & (1 << (write_fd % 8)),
        0,
        "write end must be reported writable"
    );
}

/// A blocking `select` on a FULL in-memory pipe's write end must park on the
/// pipe's readiness fd with the event that fd actually delivers (`POLLIN` on
/// the readiness pipe's read end), exactly as `ppoll` does. Parking with the
/// guest's `POLLOUT` on that read end never wakes, so the guest slept out its
/// whole timeout after the reader drained the pipe.
#[test]
fn pselect6_parks_full_pipe_write_end_on_readiness_pipe_pollin() {
    const SYS_PSELECT6: u64 = 72;
    let mut rig = SpliceTestRig::new(0x20000);
    let (_read_fd, write_fd) = rig.pipe2(0x4200);
    let room = rig
        .dispatcher
        .splice_pipe_write_room(write_fd as i32)
        .expect("in-memory pipe reports room");
    rig.memory.write_bytes(0x8000, &vec![0xa5u8; room]).unwrap();
    assert_eq!(
        rig.run(
            SpliceTestRig::SYS_WRITE,
            [write_fd, 0x8000, room as u64, 0, 0, 0]
        ),
        DispatchOutcome::returned_len_or_errno(room),
    );
    let write_poll_fd = match &*rig
        .dispatcher
        .open_file(write_fd as i32)
        .expect("write file")
        .description
        .inspect()
        .expect("open description")
    {
        OpenDescription::PipeWriter { pipe, .. } => pipe
            .write_poll_fd()
            .expect("pipe must have write poll fd")
            .raw(),
        other => panic!("unexpected open description: {other:?}"),
    };

    let writefds_addr = 0x6100u64;
    let timeout_addr = 0x6200u64;
    let mut set = [0u8; 128];
    set[(write_fd / 8) as usize] |= 1 << (write_fd % 8);
    rig.memory.write_bytes(writefds_addr, &set).unwrap();
    let mut ts = [0u8; 16];
    ts[0..8].copy_from_slice(&5i64.to_ne_bytes());
    rig.memory.write_bytes(timeout_addr, &ts).unwrap();

    let outcome = rig.run(
        SYS_PSELECT6,
        [write_fd + 1, 0, writefds_addr, 0, timeout_addr, 0],
    );
    let DispatchOutcome::WaitOnFds {
        fds,
        completion: FdWaitCompletion::Select { .. },
        ..
    } = outcome
    else {
        panic!("expected select on a full pipe to park, got {outcome:?}");
    };
    assert_eq!(
        fds.first(),
        Some((write_poll_fd, libc::POLLIN)),
        "must park on the readiness pipe with the event it delivers"
    );
}

/// LTP creat05's cleanup probe: `openat(dirfd, name, O_DIRECTORY|O_NOFOLLOW)`
/// per file, expecting ENOTDIR. Under a trusted dir the host's own
/// O_DIRECTORY|O_NOFOLLOW refusal answers that exactly — Linux reports
/// ENOTDIR for a regular file, a FIFO, AND a symlink (to a file or to a
/// directory) under that flag pair (Docker oracle, 2026-09-02) — so the lane
/// must serve it instead of falling back to a ~10-host-call resolving walk.
/// Without guest O_NOFOLLOW a symlink child must still fall back (followed).
#[cfg(target_os = "macos")]
#[test]
fn trusted_dirfd_lane_serves_nofollow_directory_probe_enotdir() {
    let (_scratch, mut dispatcher) = trusted_lane_fixture();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    let root = lane_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/walk",
        LINUX_O_DIRECTORY,
    );
    assert!(lane_dir_is_trusted(&dispatcher, root));
    let nofollow_dir = LINUX_O_RDONLY | LINUX_O_DIRECTORY | LinuxOpenFlags::NOFOLLOW.bits();
    for name in ["file.txt", "link", "fifo"] {
        let outcome =
            dispatcher.try_trusted_dirfd_openat(root as u64, name, nofollow_dir, &mut None);
        assert!(
            matches!(outcome, Some(DispatchOutcome::Errno { errno }) if errno == LINUX_ENOTDIR),
            "{name}: O_DIRECTORY|O_NOFOLLOW must be lane-served ENOTDIR, got {outcome:?}"
        );
    }
    // A directory child is still served as a trusted directory.
    let sub = lane_openat(
        &mut dispatcher,
        &mut memory,
        root as u64,
        "sub",
        nofollow_dir,
    );
    assert!(sub >= 0 && lane_dir_is_trusted(&dispatcher, sub));
    // Without guest O_NOFOLLOW the symlink child must be FOLLOWED by the
    // slow path, never refused by the lane's probe.
    assert!(
        dispatcher
            .try_trusted_dirfd_openat(
                root as u64,
                "link",
                LINUX_O_RDONLY | LINUX_O_DIRECTORY,
                &mut None
            )
            .is_none()
    );
}

#[test]
fn memfd_proc_self_fd_reopen_access_mode_and_seals() {
    // The dispatcher consumes canonical numbers, independent of the host ISA.
    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x1000]);
    let reporter = CompatReporter::default();
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    const SYS_MEMFD_CREATE: u64 = carrick_abi::syscall::nr::MEMFD_CREATE.raw();

    memory.write_bytes(0x4000, b"test_memfd\0").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_MEMFD_CREATE,
        [0x4000, 2, 0, 0, 0, 0],
    );
    let orig_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("memfd_create failed: {other:?}"),
    };
    assert!(orig_fd >= 0);

    const F_ADD_SEALS: u64 = 1033;
    const F_GET_SEALS: u64 = 1034;
    const F_SEAL_GROW: u64 = 4;
    const F_SEAL_WRITE: u64 = 8;
    const SYS_FCNTL: u64 = 25;

    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_FCNTL,
        [orig_fd as u64, F_ADD_SEALS, F_SEAL_GROW, 0, 0, 0],
    );
    assert!(matches!(outcome, DispatchOutcome::Returned { value: 0 }));

    const SYS_OPENAT: u64 = 56;
    let ro_path = format!("/proc/self/fd/{orig_fd}\0");
    memory.write_bytes(0x4100, ro_path.as_bytes()).unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [(-100_i64) as u64, 0x4100, LINUX_O_RDONLY, 0, 0, 0],
    );
    let ro_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat O_RDONLY failed: {other:?}"),
    };
    assert!(ro_fd >= 0);
    assert_ne!(ro_fd, orig_fd);

    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_FCNTL,
        [ro_fd as u64, F_GET_SEALS, 0, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::returned_u64_or_errno(F_SEAL_GROW));

    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_FCNTL,
        [ro_fd as u64, F_ADD_SEALS, F_SEAL_WRITE, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::errno(LINUX_EPERM));

    const SYS_WRITE: u64 = 64;
    memory.write_bytes(0x4200, b"data").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_WRITE,
        [ro_fd as u64, 0x4200, 4, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::errno(LINUX_EBADF));

    let rw_path = format!("/proc/self/fd/{ro_fd}\0");
    memory.write_bytes(0x4300, rw_path.as_bytes()).unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [(-100_i64) as u64, 0x4300, LINUX_O_RDWR, 0, 0, 0],
    );
    let rw_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat O_RDWR failed: {other:?}"),
    };
    assert!(rw_fd >= 0);

    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_FCNTL,
        [rw_fd as u64, F_ADD_SEALS, F_SEAL_WRITE, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 0 });

    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_FCNTL,
        [ro_fd as u64, F_GET_SEALS, 0, 0, 0, 0],
    );
    assert_eq!(
        outcome,
        DispatchOutcome::returned_u64_or_errno(F_SEAL_GROW | F_SEAL_WRITE)
    );
}

#[test]
fn memfd_proc_self_fd_reopen_trunc_shares_inode() {
    // The dispatcher consumes canonical numbers, independent of the host ISA.
    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x4000, vec![0xab; 0x10000]);
    let reporter = CompatReporter::default();
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    const SYS_MEMFD_CREATE: u64 = carrick_abi::syscall::nr::MEMFD_CREATE.raw();

    const SYS_OPENAT: u64 = carrick_abi::syscall::nr::OPENAT.raw();

    const SYS_WRITE: u64 = carrick_abi::syscall::nr::WRITE.raw();

    const SYS_READ: u64 = carrick_abi::syscall::nr::READ.raw();

    const SYS_LSEEK: u64 = carrick_abi::syscall::nr::LSEEK.raw();

    const SYS_FSTAT: u64 = carrick_abi::syscall::nr::FSTAT.raw();

    memory.write_bytes(0x4000, b"test_trunc\0").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_MEMFD_CREATE,
        [0x4000, 0, 0, 0, 0, 0],
    );
    let orig_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("memfd_create failed: {other:?}"),
    };
    assert!(orig_fd >= 0);

    // Write 8192 bytes
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_WRITE,
        [orig_fd as u64, 0x6000, 8192, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 8192 });

    let st = dispatcher.fd_stat_record(orig_fd).expect("stat on orig_fd");
    assert_eq!(st.size, 8192);

    // Reopen through /proc/self/fd/N with O_TRUNC
    let trunc_path = format!("/proc/self/fd/{orig_fd}\0");
    memory.write_bytes(0x4100, trunc_path.as_bytes()).unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [
            (-100_i64) as u64,
            0x4100,
            LINUX_O_RDWR | LINUX_O_TRUNC,
            0o600,
            0,
            0,
        ],
    );
    let trunc_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat /proc/self/fd/N O_TRUNC failed: {other:?}"),
    };
    assert!(trunc_fd >= 0);

    // fstat on original fd must report st_size == 0
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_FSTAT,
        [orig_fd as u64, 0x5000, 0, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 0 });
    let st_size = i64::from_ne_bytes(
        memory
            .read_bytes(0x5000 + 48, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(st_size, 0, "fstat on original fd must report st_size == 0");

    let st_orig = dispatcher
        .fd_stat_record(orig_fd)
        .expect("stat on orig_fd after trunc");
    assert_eq!(
        st_orig.size, 0,
        "fd_stat_record on original fd must report size 0"
    );

    // Seek to 0 and read on original fd must return 0 bytes
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_LSEEK,
        [orig_fd as u64, 0, 0, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 0 });

    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_READ,
        [orig_fd as u64, 0x6000, 100, 0, 0, 0],
    );
    assert_eq!(
        outcome,
        DispatchOutcome::Returned { value: 0 },
        "read on original fd must return 0 bytes"
    );
}

#[test]
fn pwrite64_to_memfd_returns_without_deadlock() {
    // The dispatcher consumes canonical numbers, independent of the host ISA.
    let mut dispatcher = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    let reporter = CompatReporter::default();
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    const SYS_MEMFD_CREATE: u64 = carrick_abi::syscall::nr::MEMFD_CREATE.raw();
    const SYS_PWRITE64: u64 = 68;

    memory.write_bytes(0x4000, b"pwrite_memfd\0").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_MEMFD_CREATE,
        [0x4000, 0, 0, 0, 0, 0],
    );
    let fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("memfd_create failed: {other:?}"),
    };
    assert!(fd >= 0);

    memory.write_bytes(0x5000, b"hello memfd pwrite64").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_PWRITE64,
        [fd as u64, 0x5000, 20, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 20 });
}

#[test]
fn proc_self_fd_reopen_overlay_file_write_after_reopen_visible_in_reopened() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();

    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x2000]);
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    const SYS_OPENAT: u64 = 56;
    const SYS_CLOSE: u64 = 57;
    const SYS_READ: u64 = 63;
    const SYS_WRITE: u64 = 64;

    // 1. Create a regular file through the overlay with O_RDWR.
    memory.write_bytes(0x4000, b"/test_reopen.txt\0").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_RDWR,
            0o644,
            0,
            0,
        ],
    );
    let orig_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat create failed: {other:?}"),
    };
    assert!(orig_fd >= 0);

    // Initial write
    memory.write_bytes(0x4100, b"initial ").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_WRITE,
        [orig_fd as u64, 0x4100, 8, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 8 });

    // 2. Re-open read-only through /proc/self/fd/<orig_fd>.
    let ro_path = format!("/proc/self/fd/{orig_fd}\0");
    memory.write_bytes(0x4200, ro_path.as_bytes()).unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [LINUX_AT_FDCWD, 0x4200, LINUX_O_RDONLY, 0, 0, 0],
    );
    let ro_fd = match outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat /proc/self/fd failed: {other:?}"),
    };
    assert!(ro_fd >= 0);
    assert_ne!(ro_fd, orig_fd);

    // 3. Write through the original fd AFTER the read-only re-open.
    memory.write_bytes(0x4300, b"subsequent").unwrap();
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_WRITE,
        [orig_fd as u64, 0x4300, 10, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 10 });

    // 4. Read bytes back through the re-opened fd: must see the subsequent write!
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_READ,
        [ro_fd as u64, 0x4400, 18, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::Returned { value: 18 });
    let read_bytes = memory.read_bytes(0x4400, 18).unwrap();
    assert_eq!(read_bytes, b"initial subsequent");

    // Re-opened fd is read-only, write must fail with EBADF
    let outcome = run(
        &mut dispatcher,
        &mut memory,
        SYS_WRITE,
        [ro_fd as u64, 0x4300, 10, 0, 0, 0],
    );
    assert_eq!(outcome, DispatchOutcome::errno(LINUX_EBADF));

    run(
        &mut dispatcher,
        &mut memory,
        SYS_CLOSE,
        [orig_fd as u64, 0, 0, 0, 0, 0],
    );
    run(
        &mut dispatcher,
        &mut memory,
        SYS_CLOSE,
        [ro_fd as u64, 0, 0, 0, 0, 0],
    );
}

#[test]
fn proc_self_fd_reopen_offsets_are_independent() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();

    let reporter = CompatReporter::default();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x2000]);
    let run = |d: &mut SyscallDispatcher, m: &mut LinearMemory, nr: u64, args: [u64; 6]| {
        d.dispatch(
            &d.capture_one_task_context().unwrap(),
            SyscallRequest::new(nr, SyscallArgs::from(args)),
            m,
            &reporter,
        )
        .unwrap()
    };

    const SYS_OPENAT: u64 = 56;
    const SYS_CLOSE: u64 = 57;
    const SYS_LSEEK: u64 = 62;
    const SYS_READ: u64 = 63;
    const SYS_WRITE: u64 = 64;

    // --- Part A: Regular host file ---
    memory.write_bytes(0x4000, b"/test_offsets.txt\0").unwrap();
    let orig_fd = match run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_RDWR,
            0o644,
            0,
            0,
        ],
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat failed: {other:?}"),
    };

    memory.write_bytes(0x4100, b"abcdefghij").unwrap();
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_WRITE,
            [orig_fd as u64, 0x4100, 10, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 10 },
    );

    // Seek orig_fd back to offset 0
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_LSEEK,
            [orig_fd as u64, 0, 0, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 0 },
    );

    // Reopen through /proc/self/fd/<orig_fd>
    let ro_path = format!("/proc/self/fd/{orig_fd}\0");
    memory.write_bytes(0x4200, ro_path.as_bytes()).unwrap();
    let ro_fd = match run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [LINUX_AT_FDCWD, 0x4200, LINUX_O_RDONLY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat ro failed: {other:?}"),
    };

    // Read 3 bytes from orig_fd -> should read "abc", orig_fd offset is now 3
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [orig_fd as u64, 0x4300, 3, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 3 },
    );
    assert_eq!(memory.read_bytes(0x4300, 3).unwrap(), b"abc");

    // Read 4 bytes from ro_fd -> should read "abcd", ro_fd offset is now 4 (independent!)
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [ro_fd as u64, 0x4300, 4, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 4 },
    );
    assert_eq!(memory.read_bytes(0x4300, 4).unwrap(), b"abcd");

    // Read 3 more bytes from orig_fd -> should read "def", proving orig_fd was at 3
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [orig_fd as u64, 0x4300, 3, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 3 },
    );
    assert_eq!(memory.read_bytes(0x4300, 3).unwrap(), b"def");

    // Read 4 more bytes from ro_fd -> should read "efgh", proving ro_fd was at 4
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [ro_fd as u64, 0x4300, 4, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 4 },
    );
    assert_eq!(memory.read_bytes(0x4300, 4).unwrap(), b"efgh");

    run(
        &mut dispatcher,
        &mut memory,
        SYS_CLOSE,
        [orig_fd as u64, 0, 0, 0, 0, 0],
    );
    run(
        &mut dispatcher,
        &mut memory,
        SYS_CLOSE,
        [ro_fd as u64, 0, 0, 0, 0, 0],
    );

    // --- Part B: Anonymous O_TMPFILE host file ---
    memory.write_bytes(0x4000, b".\0").unwrap();
    let tmp_fd = match run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [
            LINUX_AT_FDCWD,
            0x4000,
            carrick_abi::LINUX_O_TMPFILE | LINUX_O_RDWR,
            0o600,
            0,
            0,
        ],
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat O_TMPFILE failed: {other:?}"),
    };

    memory.write_bytes(0x4100, b"0123456789").unwrap();
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_WRITE,
            [tmp_fd as u64, 0x4100, 10, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 10 },
    );

    // Seek tmp_fd back to 0
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_LSEEK,
            [tmp_fd as u64, 0, 0, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 0 },
    );

    // Reopen through /proc/self/fd/<tmp_fd>
    let ro_tmp_path = format!("/proc/self/fd/{tmp_fd}\0");
    memory.write_bytes(0x4200, ro_tmp_path.as_bytes()).unwrap();
    let ro_tmp_fd = match run(
        &mut dispatcher,
        &mut memory,
        SYS_OPENAT,
        [LINUX_AT_FDCWD, 0x4200, LINUX_O_RDONLY, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("openat ro tmpfile failed: {other:?}"),
    };

    // Read 3 bytes from tmp_fd -> should read "012", tmp_fd offset is now 3
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [tmp_fd as u64, 0x4300, 3, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 3 },
    );
    assert_eq!(memory.read_bytes(0x4300, 3).unwrap(), b"012");

    // Read 4 bytes from ro_tmp_fd -> should read "0123", ro_tmp_fd offset is now 4 (independent!)
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [ro_tmp_fd as u64, 0x4300, 4, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 4 },
    );
    assert_eq!(memory.read_bytes(0x4300, 4).unwrap(), b"0123");

    // Read 3 more bytes from tmp_fd -> should read "345", proving tmp_fd offset was at 3
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [tmp_fd as u64, 0x4300, 3, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 3 },
    );
    assert_eq!(memory.read_bytes(0x4300, 3).unwrap(), b"345");

    // Read 4 more bytes from ro_tmp_fd -> should read "4567", proving ro_tmp_fd offset was at 4
    assert_eq!(
        run(
            &mut dispatcher,
            &mut memory,
            SYS_READ,
            [ro_tmp_fd as u64, 0x4300, 4, 0, 0, 0]
        ),
        DispatchOutcome::Returned { value: 4 },
    );
    assert_eq!(memory.read_bytes(0x4300, 4).unwrap(), b"4567");

    run(
        &mut dispatcher,
        &mut memory,
        SYS_CLOSE,
        [tmp_fd as u64, 0, 0, 0, 0, 0],
    );
    run(
        &mut dispatcher,
        &mut memory,
        SYS_CLOSE,
        [ro_tmp_fd as u64, 0, 0, 0, 0, 0],
    );
}

#[test]
fn lseek_data_and_hole_across_backends() {
    use carrick_abi::{LINUX_ENXIO, LINUX_SEEK_DATA, LINUX_SEEK_HOLE};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    let dispatcher = SyscallDispatcher::new();
    let mut memory = LinearMemory::new(0x1000, vec![0; 0x10000]);
    let reporter = CompatReporter::default();

    const SYS_LSEEK: u64 = 62;

    let lseek =
        |dispatcher: &SyscallDispatcher, fd: i32, off: i64, whence: u64, mem: &mut LinearMemory| {
            let ctx = dispatcher.capture_one_task_context().unwrap();
            match dispatcher
                .dispatch_normalized(
                    &ctx,
                    SyscallRequest::new(
                        SYS_LSEEK,
                        SyscallArgs::from([fd as u64, off as u64, whence, 0, 0, 0]),
                    ),
                    mem,
                    &reporter,
                    None,
                )
                .expect("claimed")
            {
                Ok(outcome) => outcome,
                Err(crate::dispatch::DispatchError::Errno(errno)) => DispatchOutcome::errno(errno),
                other => panic!("unexpected outcome: {other:?}"),
            }
        };

    // 1. Dense in-memory file (100 bytes)
    let dense_desc = OpenDescription::File {
        base: OpenDescriptionBase::new(0),
        path: "/dense_file".to_string(),
        metadata: RootFsMetadata {
            path: PathBuf::from("/dense_file"),
            kind: RootFsEntryKind::File,
            mode: 0o644,
            size: 100,
        },
        contents: FileContents::dense(vec![0xAA; 100]),
        offset: 0,
        writable: true,
    };
    let dense_fd = match dispatcher.install_fd(dense_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install dense fd: {other:?}"),
    };

    // SEEK_DATA
    assert_eq!(
        lseek(&dispatcher, dense_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 50, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 50 }
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 100, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 200, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, -1, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // SEEK_HOLE
    assert_eq!(
        lseek(&dispatcher, dense_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 50, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 100, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 200, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, -1, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // Check offset was updated to 100 by the last successful SEEK_HOLE
    assert_eq!(
        lseek(&dispatcher, dense_fd, 0, LINUX_SEEK_CUR, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );

    // Invalid whence
    assert_eq!(
        lseek(&dispatcher, dense_fd, 0, 5, &mut memory),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    assert_eq!(
        lseek(&dispatcher, dense_fd, 0, u64::MAX, &mut memory),
        DispatchOutcome::errno(LINUX_EINVAL)
    );

    // 2. RootFsBacked file (100 bytes)
    let rootfs_desc = OpenDescription::File {
        base: OpenDescriptionBase::new(0),
        path: "/rootfs_file".to_string(),
        metadata: RootFsMetadata {
            path: PathBuf::from("/rootfs_file"),
            kind: RootFsEntryKind::File,
            mode: 0o644,
            size: 100,
        },
        contents: FileContents::shared_backed(Arc::from(vec![0xBB; 100]), BTreeMap::new(), 100),
        offset: 0,
        writable: true,
    };
    let rootfs_fd = match dispatcher.install_fd(rootfs_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install rootfs fd: {other:?}"),
    };
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, 50, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 50 }
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, 100, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, -1, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, 50, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, 100, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, rootfs_fd, -1, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // 3. InMemoryFile (100 bytes)
    let memfile_desc = OpenDescription::InMemoryFile {
        base: OpenDescriptionBase::new(0),
        path: "/inmem_file".to_string(),
        contents: Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
            vec![0xCC; 100],
        ))),
        offset: 0,
        writable: true,
        max_size: 1000,
    };
    let memfile_fd = match dispatcher.install_fd(memfile_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install memfile fd: {other:?}"),
    };
    assert_eq!(
        lseek(&dispatcher, memfile_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, 50, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 50 }
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, 100, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, -1, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, 50, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, 100, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, memfile_fd, -1, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // 4. SyntheticFile (100 bytes)
    let synth_desc = OpenDescription::SyntheticFile {
        base: OpenDescriptionBase::new(0),
        path: "/synth_file".to_string(),
        contents: vec![0xDD; 100],
        offset: 0,
        origin: carrick_vfs::SyntheticOrigin::Blob,
    };
    let synth_fd = match dispatcher.install_fd(synth_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install synth fd: {other:?}"),
    };
    assert_eq!(
        lseek(&dispatcher, synth_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, 50, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 50 }
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, 100, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, -1, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, 50, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, 100, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, synth_fd, -1, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // 5. HostBacked file (1 MiB sparse file: 4 KiB data at 0, hole, 4 KiB data at 512 KiB, hole to EOF)
    use std::os::fd::AsRawFd;
    let temp = tempfile::NamedTempFile::new().unwrap();
    let raw_fd = temp.as_file().as_raw_fd();
    unsafe {
        assert_eq!(libc::ftruncate(raw_fd, 1048576), 0);
        let buf = [0xEEu8; 4096];
        assert_eq!(libc::pwrite(raw_fd, buf.as_ptr().cast(), 4096, 0), 4096);
        assert_eq!(
            libc::pwrite(raw_fd, buf.as_ptr().cast(), 4096, 524288),
            4096
        );
    }
    let owned_fd: std::os::fd::OwnedFd = temp.into_file().into();
    let host_backed_desc = OpenDescription::File {
        base: OpenDescriptionBase::new(0),
        path: "/host_backed_sparse".to_string(),
        metadata: RootFsMetadata {
            path: PathBuf::from("/host_backed_sparse"),
            kind: RootFsEntryKind::File,
            mode: 0o644,
            size: 1048576,
        },
        contents: FileContents::host_backed(owned_fd),
        offset: 0,
        writable: true,
    };
    let host_backed_fd = match dispatcher.install_fd(host_backed_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install host-backed fd: {other:?}"),
    };
    assert_eq!(
        lseek(&dispatcher, host_backed_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            100,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            4096,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 524288 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            524288,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 524288 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            528384,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            1048576,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            -1,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    assert_eq!(
        lseek(&dispatcher, host_backed_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 4096 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            100,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 4096 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            4096,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 4096 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            524288,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 528384 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            528384,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 528384 }
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            1048576,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            -1,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // Verify offset was tracked in OpenDescription::File
    assert_eq!(
        lseek(
            &dispatcher,
            host_backed_fd,
            4096,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::Returned { value: 524288 }
    );
    assert_eq!(
        lseek(&dispatcher, host_backed_fd, 0, LINUX_SEEK_CUR, &mut memory),
        DispatchOutcome::Returned { value: 524288 }
    );

    // 6. HostFile
    use std::os::fd::IntoRawFd;
    let temp_hf = tempfile::NamedTempFile::new().unwrap();
    let path_hf = temp_hf.path().to_path_buf();
    let raw_hf = temp_hf.into_file().into_raw_fd();
    unsafe {
        assert_eq!(libc::ftruncate(raw_hf, 1048576), 0);
        let buf = [0xFFu8; 4096];
        assert_eq!(libc::pwrite(raw_hf, buf.as_ptr().cast(), 4096, 0), 4096);
        assert_eq!(
            libc::pwrite(raw_hf, buf.as_ptr().cast(), 4096, 524288),
            4096
        );
    }
    let hf_desc = OpenDescription::HostFile {
        base: OpenDescriptionBase::new(0),
        host_fd: HostFdRef::new(raw_hf),
        metadata: RootFsMetadata {
            path: path_hf,
            kind: RootFsEntryKind::File,
            mode: 0o644,
            size: 1048576,
        },
        writable: true,
    };
    let hf_fd = match dispatcher.install_fd(hf_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install host file fd: {other:?}"),
    };
    assert_eq!(
        lseek(&dispatcher, hf_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 100, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 100 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 4096, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 524288 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 524288, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::Returned { value: 524288 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 528384, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 1048576, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, -1, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    assert_eq!(
        lseek(&dispatcher, hf_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 4096 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 100, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 4096 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 4096, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 4096 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 524288, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 528384 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 528384, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::Returned { value: 528384 }
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, 1048576, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );
    assert_eq!(
        lseek(&dispatcher, hf_fd, -1, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_ENXIO)
    );

    // 7. Directory returns EINVAL on whence 3/4
    let dir_open = test_directory_open_file("/some_dir");
    let dir_fd = match dispatcher.install_fd_at_or_above(3, dir_open) {
        Ok(fd) => fd,
        Err(e) => panic!("install dir fd: {e:?}"),
    };
    assert_eq!(
        lseek(&dispatcher, dir_fd, 0, LINUX_SEEK_DATA, &mut memory),
        DispatchOutcome::errno(LINUX_EINVAL)
    );
    assert_eq!(
        lseek(&dispatcher, dir_fd, 0, LINUX_SEEK_HOLE, &mut memory),
        DispatchOutcome::errno(LINUX_EINVAL)
    );

    // 8. Pipe returns ESPIPE on whence 3/4
    let pipe_pair = TestPipePair::new(4096, 4096);
    let pipe_read = pipe_pair.in_read_fd;
    let pipe_write = pipe_pair.in_write_fd;
    assert_eq!(
        lseek(
            &pipe_pair.dispatcher,
            pipe_read,
            0,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE)
    );
    assert_eq!(
        lseek(
            &pipe_pair.dispatcher,
            pipe_read,
            0,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE)
    );
    assert_eq!(
        lseek(
            &pipe_pair.dispatcher,
            pipe_write,
            0,
            LINUX_SEEK_DATA,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE)
    );
    assert_eq!(
        lseek(
            &pipe_pair.dispatcher,
            pipe_write,
            0,
            LINUX_SEEK_HOLE,
            &mut memory
        ),
        DispatchOutcome::errno(LINUX_ESPIPE)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_seekholemap_truncate_write_cycle() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    memory.write_bytes(0x4000, b"/test_sparse.bin\0").unwrap();
    memory.write_bytes(0x5000, b"x\0").unwrap();

    let fd = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56, // openat
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_RDWR | LINUX_O_TRUNC,
            0o644,
            0,
            0,
        ],
    );
    assert!(fd >= 0, "openat failed: {fd}");

    for offset in [4096u64, 8192, 16384] {
        let rc_trunc = lane_syscall(&mut dispatcher, &mut memory, 46, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(rc_trunc, 0, "ftruncate(0) failed");

        let rc_pwrite = lane_syscall(
            &mut dispatcher,
            &mut memory,
            68, // pwrite64
            [fd as u64, 0x5000, 1, offset, 0, 0],
        );
        assert_eq!(rc_pwrite, 1, "pwrite64 failed");

        let rc_sync = lane_syscall(&mut dispatcher, &mut memory, 82, [fd as u64, 0, 0, 0, 0, 0]);
        assert_eq!(rc_sync, 0, "fsync failed");

        let d0 = lane_syscall(
            &mut dispatcher,
            &mut memory,
            62, // lseek
            [fd as u64, 0, LINUX_SEEK_DATA as u64, 0, 0, 0],
        );
        assert_eq!(d0, offset as i64, "SEEK_DATA at 0 must find {offset}");

        let h0 = lane_syscall(
            &mut dispatcher,
            &mut memory,
            62, // lseek
            [fd as u64, 0, LINUX_SEEK_HOLE as u64, 0, 0, 0],
        );
        assert_eq!(h0, 0, "SEEK_HOLE at 0 must find 0");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn host_sparse_extents_preserve_linux_holes_inside_apfs_allocations() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    memory.write_bytes(0x4000, b"/lseek11.bin\0").unwrap();
    memory.write_bytes(0x5000, b"data").unwrap();
    let fd = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56,
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_RDWR | LINUX_O_TRUNC,
            0o644,
            0,
            0,
        ],
    );
    assert!(fd >= 0, "openat failed: {fd}");
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            46,
            [fd as u64, 30 * 4096, 0, 0, 0, 0],
        ),
        0
    );
    for offset in [0, 10 * 4096, 20 * 4096, 30 * 4096 - 128] {
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                62,
                [fd as u64, offset, LINUX_SEEK_SET as u64, 0, 0, 0],
            ),
            offset as i64
        );
        assert_eq!(
            lane_syscall(
                &mut dispatcher,
                &mut memory,
                64,
                [fd as u64, 0x5000, 4, 0, 0, 0],
            ),
            4,
        );
    }

    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            62,
            [fd as u64, 0, LINUX_SEEK_HOLE as u64, 0, 0, 0],
        ),
        4096
    );
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            63,
            [fd as u64, 0x6000, 1023, 0, 0, 0],
        ),
        1023
    );
    assert_eq!(memory.read_bytes(0x6000, 1023).unwrap(), vec![0; 1023]);
}

#[cfg(target_os = "macos")]
#[test]
fn sendfile_rejects_invalid_and_read_only_destinations_before_copying() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);
    memory.write_bytes(0x4000, b"/source\0").unwrap();
    memory.write_bytes(0x4100, b"/destination\0").unwrap();
    memory.write_bytes(0x5000, b"x").unwrap();

    let source = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56,
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_RDWR | LINUX_O_TRUNC,
            0o644,
            0,
            0,
        ],
    );
    assert!(source >= 0);
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            68,
            [source as u64, 0x5000, 1, 0, 0, 0],
        ),
        1
    );
    let destination = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56,
        [
            LINUX_AT_FDCWD,
            0x4100,
            LINUX_O_CREAT | LINUX_O_RDONLY,
            0o644,
            0,
            0,
        ],
    );
    assert!(destination >= 0);

    let ebadf = -i64::from(LINUX_EBADF.get());
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            71,
            [destination as u64, source as u64, 0, 1, 0, 0],
        ),
        ebadf
    );
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            71,
            [u64::MAX, source as u64, 0, 1, 0, 0],
        ),
        ebadf
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_creat_through_guest_created_symlink_to_dir() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/realdir").unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    // Guest creates symlink /symdir -> realdir
    memory.write_bytes(0x4000, b"realdir\0").unwrap();
    memory.write_bytes(0x5000, b"/symdir\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        36,
        [0x4000, LINUX_AT_FDCWD, 0x5000, 0, 0, 0],
    );
    assert_eq!(rc, 0, "symlinkat failed: {rc}");

    // Guest creates file inside /symdir/testfile.txt
    memory
        .write_bytes(0x6000, b"/symdir/testfile.txt\0")
        .unwrap();
    let fd = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56, // openat
        [
            LINUX_AT_FDCWD,
            0x6000,
            LINUX_O_CREAT | LINUX_O_WRONLY,
            0o644,
            0,
            0,
        ],
    );
    assert!(fd >= 0, "creat through symlink to dir failed: {fd}");
}

#[cfg(target_os = "macos")]
#[test]
fn test_intermediate_symlink_loop_returns_eloop() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/test_eloop").unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    // Guest creates test_eloop/test_eloop -> ../test_eloop
    memory.write_bytes(0x4000, b"../test_eloop\0").unwrap();
    memory
        .write_bytes(0x5000, b"/test_eloop/test_eloop\0")
        .unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            36,
            [0x4000, LINUX_AT_FDCWD, 0x5000, 0, 0, 0]
        ),
        0
    );

    // Path repeating /test_eloop 43 times
    let mut path = "/test_eloop".to_string();
    for _ in 0..42 {
        path.push_str("/test_eloop");
    }
    memory
        .write_bytes(0x6000, format!("{path}\0").as_bytes())
        .unwrap();

    // lstat on 43-hop path must return ELOOP, not 0!
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79, // newfstatat
        [
            LINUX_AT_FDCWD,
            0x6000,
            0x7000,
            LINUX_AT_SYMLINK_NOFOLLOW,
            0,
            0,
        ],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ELOOP.get()),
        "lstat on 43-hop intermediate loop should be ELOOP"
    );

    // readlink on 43-hop path must return ELOOP, not succeed!
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        78, // readlinkat
        [LINUX_AT_FDCWD, 0x6000, 0x7000, 1024, 0, 0],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ELOOP.get()),
        "readlink on 43-hop intermediate loop should be ELOOP"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_rename_symlink_into_symlinked_dir_preserves_symlink() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/realdir").unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    // Create /symdir -> realdir
    memory.write_bytes(0x4000, b"realdir\0").unwrap();
    memory.write_bytes(0x5000, b"/symdir\0").unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            36,
            [0x4000, LINUX_AT_FDCWD, 0x5000, 0, 0, 0]
        ),
        0
    );

    // Create /mylink -> target_value
    memory.write_bytes(0x4000, b"target_value\0").unwrap();
    memory.write_bytes(0x5000, b"/mylink\0").unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            36,
            [0x4000, LINUX_AT_FDCWD, 0x5000, 0, 0, 0]
        ),
        0
    );

    // Rename /mylink -> /symdir/movedlink
    memory.write_bytes(0x4000, b"/mylink\0").unwrap();
    memory.write_bytes(0x5000, b"/symdir/movedlink\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        38, // renameat
        [LINUX_AT_FDCWD, 0x4000, LINUX_AT_FDCWD, 0x5000, 0, 0],
    );
    assert_eq!(rc, 0, "renameat failed: {rc}");

    // lstat /symdir/movedlink should report S_IFLNK
    memory.write_bytes(0x6000, b"/symdir/movedlink\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79, // newfstatat
        [
            LINUX_AT_FDCWD,
            0x6000,
            0x7000,
            LINUX_AT_SYMLINK_NOFOLLOW,
            0,
            0,
        ],
    );
    assert_eq!(rc, 0, "newfstatat failed: {rc}");
    let mode = u32::from_ne_bytes(
        memory
            .read_bytes(0x7000 + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        mode & 0o170000,
        0o120000,
        "moved link must still be S_IFLNK"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn test_rmdir_after_unlinking_files() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    // Create /testdir
    memory.write_bytes(0x4000, b"/testdir\0").unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            34,
            [LINUX_AT_FDCWD, 0x4000, 0o755, 0, 0, 0]
        ),
        0
    );

    // Create /testdir/file1, /testdir/file2
    memory.write_bytes(0x4000, b"/testdir/file1\0").unwrap();
    let fd1 = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56,
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_WRONLY,
            0o644,
            0,
            0,
        ],
    );
    assert!(fd1 >= 0);
    lane_syscall(
        &mut dispatcher,
        &mut memory,
        57,
        [fd1 as u64, 0, 0, 0, 0, 0],
    );
    // Create /testdir/file2
    memory.write_bytes(0x4000, b"/testdir/file2\0").unwrap();
    let fd2 = lane_syscall(
        &mut dispatcher,
        &mut memory,
        56,
        [
            LINUX_AT_FDCWD,
            0x4000,
            LINUX_O_CREAT | LINUX_O_WRONLY,
            0o644,
            0,
            0,
        ],
    );
    assert!(fd2 >= 0);
    lane_syscall(
        &mut dispatcher,
        &mut memory,
        57,
        [fd2 as u64, 0, 0, 0, 0, 0],
    );

    // Stat /testdir while files exist: caches InodeRecord in dentry cache
    memory.write_bytes(0x4000, b"/testdir\0").unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            79,
            [
                LINUX_AT_FDCWD,
                0x4000,
                0x7000,
                LINUX_AT_SYMLINK_NOFOLLOW,
                0,
                0
            ]
        ),
        0
    );

    // Unlink both files
    memory.write_bytes(0x4000, b"/testdir/file1\0").unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            35,
            [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]
        ),
        0
    );
    memory.write_bytes(0x4000, b"/testdir/file2\0").unwrap();
    assert_eq!(
        lane_syscall(
            &mut dispatcher,
            &mut memory,
            35,
            [LINUX_AT_FDCWD, 0x4000, 0, 0, 0, 0]
        ),
        0
    );

    // Check fstatat on /testdir -> st_nlink must be 2, not stale!
    memory.write_bytes(0x4000, b"/testdir\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [
            LINUX_AT_FDCWD,
            0x4000,
            0x7000,
            LINUX_AT_SYMLINK_NOFOLLOW,
            0,
            0,
        ],
    );
    assert_eq!(rc, 0);
    let nlink = u32::from_ne_bytes(
        memory
            .read_bytes(0x7000 + 20, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(nlink, 2, "empty dir nlink must be 2");

    // rmdir /testdir via unlinkat(..., AT_REMOVEDIR)
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        35,
        [LINUX_AT_FDCWD, 0x4000, 0x200, 0, 0, 0],
    );
    assert_eq!(rc, 0, "rmdir should succeed");
}

#[cfg(target_os = "macos")]
#[test]
fn test_stat_absolute_path_after_chroot() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/jail").unwrap();
    backend
        .set_file_contents("/jail/testfile", b"hello".to_vec())
        .unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    // Set chroot root to /jail
    dispatcher
        .capture_one_task_context()
        .unwrap()
        .resources()
        .fs_context()
        .set_chroot_root(Some("/jail".to_owned()));

    // stat("/testfile") - on unchanged code, dentry fast path looks up /testfile on rootfs and fails ENOENT (-2)
    memory.write_bytes(0x4000, b"/testfile\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(rc, 0, "stat(/testfile) after chroot should succeed");
}

#[cfg(target_os = "macos")]
#[test]
fn test_stat_and_lookup_dot_leaf() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/mydir").unwrap();
    backend
        .set_file_contents("/mydir/myfile", b"data".to_vec())
        .unwrap();
    backend.symlink(".", "/mydir/dotsym").unwrap();
    backend.symlink("/mydir/myfile", "/mydir/filesym").unwrap();
    backend.symlink("/mydir", "/mydir/dirsym").unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x10000]);

    // 1. stat("/mydir/.") succeeds and reports S_IFDIR
    memory.write_bytes(0x4000, b"/mydir/.\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(rc, 0, "stat(/mydir/.) should succeed");
    let mode = u32::from_ne_bytes(
        memory
            .read_bytes(0x7000 + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(mode & 0o170000, 0o040000, "must be S_IFDIR");

    // 2. stat("/mydir/myfile/.") fails with ENOTDIR (-20)
    memory.write_bytes(0x4000, b"/mydir/myfile/.\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ENOTDIR.get()),
        "stat(/mydir/myfile/.) should be ENOTDIR"
    );

    // 3. stat("/mydir/dotsym") followed resolves to . (/mydir) and reports S_IFDIR
    memory.write_bytes(0x4000, b"/mydir/dotsym\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(rc, 0, "stat(/mydir/dotsym) should succeed");
    let mode = u32::from_ne_bytes(
        memory
            .read_bytes(0x7000 + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(mode & 0o170000, 0o040000, "dotsym followed must be S_IFDIR");

    // 4. stat and lstat on "/mydir/myfile/" fails with ENOTDIR
    memory.write_bytes(0x4000, b"/mydir/myfile/\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ENOTDIR.get()),
        "stat(/mydir/myfile/) should be ENOTDIR"
    );
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [
            LINUX_AT_FDCWD,
            0x4000,
            0x7000,
            crate::linux_abi::LINUX_AT_SYMLINK_NOFOLLOW,
            0,
            0,
        ],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ENOTDIR.get()),
        "lstat(/mydir/myfile/) should be ENOTDIR"
    );

    // 5. symlink to file with trailing slash: stat and lstat must be ENOTDIR
    memory.write_bytes(0x4000, b"/mydir/filesym/\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ENOTDIR.get()),
        "stat(/mydir/filesym/) should be ENOTDIR"
    );
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [
            LINUX_AT_FDCWD,
            0x4000,
            0x7000,
            crate::linux_abi::LINUX_AT_SYMLINK_NOFOLLOW,
            0,
            0,
        ],
    );
    assert_eq!(
        rc,
        -i64::from(crate::linux_abi::LINUX_ENOTDIR.get()),
        "lstat(/mydir/filesym/) should be ENOTDIR"
    );

    // 6. symlink to dir with trailing slash: lstat must follow and report S_IFDIR
    memory.write_bytes(0x4000, b"/mydir/dirsym/\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [
            LINUX_AT_FDCWD,
            0x4000,
            0x7000,
            crate::linux_abi::LINUX_AT_SYMLINK_NOFOLLOW,
            0,
            0,
        ],
    );
    assert_eq!(rc, 0, "lstat(/mydir/dirsym/) should follow and succeed");
    let mode = u32::from_ne_bytes(
        memory
            .read_bytes(0x7000 + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(mode & 0o170000, 0o040000, "dirsym/ must be S_IFDIR");

    // 7. symlink to dir with /.: stat must report S_IFDIR
    memory.write_bytes(0x4000, b"/mydir/dirsym/.\0").unwrap();
    let rc = lane_syscall(
        &mut dispatcher,
        &mut memory,
        79,
        [LINUX_AT_FDCWD, 0x4000, 0x7000, 0, 0, 0],
    );
    assert_eq!(rc, 0, "stat(/mydir/dirsym/.) should succeed");
    let mode = u32::from_ne_bytes(
        memory
            .read_bytes(0x7000 + 16, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(mode & 0o170000, 0o040000, "dirsym/. must be S_IFDIR");
}

#[cfg(target_os = "macos")]
#[test]
fn test_path_resolution_observable_behavior_pinned() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/mydir").unwrap();
    backend
        .set_file_contents("/mydir/myfile", b"hello world".to_vec())
        .unwrap();
    backend.symlink("/mydir", "/mydir/dirsym").unwrap();
    backend.symlink("/mydir/myfile", "/mydir/filesym").unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let mut memory = LinearMemory::new(0x4000, vec![0; 0x20000]);

    // Helpers to call each of the 7 entry points:
    // 1. openat (56)
    let call_openat = |dispatcher: &mut SyscallDispatcher,
                       memory: &mut LinearMemory,
                       dirfd: u64,
                       path: &str,
                       flags: u64|
     -> i64 {
        memory
            .write_bytes(0x4000, format!("{path}\0").as_bytes())
            .unwrap();
        lane_syscall(dispatcher, memory, 56, [dirfd, 0x4000, flags, 0, 0, 0])
    };
    // 2. newfstatat (79)
    let call_newfstatat = |dispatcher: &mut SyscallDispatcher,
                           memory: &mut LinearMemory,
                           dirfd: u64,
                           path: &str,
                           flags: u64|
     -> (i64, u32) {
        memory
            .write_bytes(0x4000, format!("{path}\0").as_bytes())
            .unwrap();
        memory.write_bytes(0x7000, &[0u8; 256]).unwrap();
        let rc = lane_syscall(dispatcher, memory, 79, [dirfd, 0x4000, 0x7000, flags, 0, 0]);
        let mode = if rc == 0 {
            u32::from_ne_bytes(
                memory
                    .read_bytes(0x7000 + 16, 4)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        } else {
            0
        };
        (rc, mode)
    };
    // 3. fstat (80)
    let call_fstat =
        |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory, fd: i32| -> (i64, u32) {
            memory.write_bytes(0x7000, &[0u8; 256]).unwrap();
            let rc = lane_syscall(dispatcher, memory, 80, [fd as u64, 0x7000, 0, 0, 0, 0]);
            let mode = if rc == 0 {
                u32::from_ne_bytes(
                    memory
                        .read_bytes(0x7000 + 16, 4)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            } else {
                0
            };
            (rc, mode)
        };
    // 4. statx (291)
    let call_statx = |dispatcher: &mut SyscallDispatcher,
                      memory: &mut LinearMemory,
                      dirfd: u64,
                      path: &str,
                      flags: u64|
     -> (i64, u32) {
        memory
            .write_bytes(0x4000, format!("{path}\0").as_bytes())
            .unwrap();
        memory.write_bytes(0x8000, &[0u8; 256]).unwrap();
        let rc = lane_syscall(
            dispatcher,
            memory,
            291,
            [dirfd, 0x4000, flags, 0x7ff, 0x8000, 0],
        );
        let mode = if rc == 0 {
            u16::from_ne_bytes(
                memory
                    .read_bytes(0x8000 + 28, 2)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ) as u32
        } else {
            0
        };
        (rc, mode)
    };
    // 5. x86_stat
    let call_x86_stat =
        |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory, path: &str| -> (i64, u32) {
            memory
                .write_bytes(0x4000, format!("{path}\0").as_bytes())
                .unwrap();
            memory.write_bytes(0x7000, &[0u8; 256]).unwrap();
            let rc = lane_syscall(
                dispatcher,
                memory,
                carrick_abi::CARRICK_PRIVATE_X86_STAT,
                [0x4000, 0x7000, 0, 0, 0, 0],
            );
            let mode = if rc == 0 {
                u32::from_ne_bytes(
                    memory
                        .read_bytes(0x7000 + 24, 4)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            } else {
                0
            };
            (rc, mode)
        };
    // 6. x86_lstat
    let call_x86_lstat =
        |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory, path: &str| -> (i64, u32) {
            memory
                .write_bytes(0x4000, format!("{path}\0").as_bytes())
                .unwrap();
            memory.write_bytes(0x7000, &[0u8; 256]).unwrap();
            let rc = lane_syscall(
                dispatcher,
                memory,
                carrick_abi::CARRICK_PRIVATE_X86_LSTAT,
                [0x4000, 0x7000, 0, 0, 0, 0],
            );
            let mode = if rc == 0 {
                u32::from_ne_bytes(
                    memory
                        .read_bytes(0x7000 + 24, 4)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            } else {
                0
            };
            (rc, mode)
        };
    // 7. x86_fstat
    let call_x86_fstat =
        |dispatcher: &mut SyscallDispatcher, memory: &mut LinearMemory, fd: i32| -> (i64, u32) {
            memory.write_bytes(0x7000, &[0u8; 256]).unwrap();
            let rc = lane_syscall(
                dispatcher,
                memory,
                carrick_abi::CARRICK_PRIVATE_X86_FSTAT,
                [fd as u64, 0x7000, 0, 0, 0, 0],
            );
            let mode = if rc == 0 {
                u32::from_ne_bytes(
                    memory
                        .read_bytes(0x7000 + 24, 4)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            } else {
                0
            };
            (rc, mode)
        };
    // 8. x86_newfstatat
    let call_x86_newfstatat = |dispatcher: &mut SyscallDispatcher,
                               memory: &mut LinearMemory,
                               dirfd: u64,
                               path: &str,
                               flags: u64|
     -> (i64, u32) {
        memory
            .write_bytes(0x4000, format!("{path}\0").as_bytes())
            .unwrap();
        memory.write_bytes(0x7000, &[0u8; 256]).unwrap();
        let rc = lane_syscall(
            dispatcher,
            memory,
            carrick_abi::CARRICK_PRIVATE_X86_NEWFSTATAT,
            [dirfd, 0x4000, 0x7000, flags, 0, 0],
        );
        let mode = if rc == 0 {
            u32::from_ne_bytes(
                memory
                    .read_bytes(0x7000 + 24, 4)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        } else {
            0
        };
        (rc, mode)
    };

    let enotdir = -i64::from(crate::linux_abi::LINUX_ENOTDIR.get());
    let eloop = -i64::from(crate::linux_abi::LINUX_ELOOP.get());

    // 1. Plain path: /mydir/myfile
    let fd = call_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/myfile",
        LINUX_O_RDONLY,
    );
    assert!(fd >= 0, "openat plain path should succeed, got {fd}");
    let (rc, mode) = call_fstat(&mut dispatcher, &mut memory, fd as i32);
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o100000,
        "fstat plain path must be S_IFREG"
    );
    let (rc, mode) = call_x86_fstat(&mut dispatcher, &mut memory, fd as i32);
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o100000,
        "x86_fstat plain path must be S_IFREG"
    );
    lane_syscall(&mut dispatcher, &mut memory, 57, [fd as u64, 0, 0, 0, 0, 0]);

    let (rc, mode) = call_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/myfile",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_statx(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/myfile",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_stat(&mut dispatcher, &mut memory, "/mydir/myfile");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_lstat(&mut dispatcher, &mut memory, "/mydir/myfile");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/myfile",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);

    // 2. Trailing slash on file: /mydir/myfile/ (ENOTDIR)
    assert_eq!(
        call_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/mydir/myfile/",
            LINUX_O_RDONLY
        ),
        enotdir
    );
    assert_eq!(
        call_newfstatat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/mydir/myfile/",
            0
        )
        .0,
        enotdir
    );
    assert_eq!(
        call_statx(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/mydir/myfile/",
            0
        )
        .0,
        enotdir
    );
    assert_eq!(
        call_x86_stat(&mut dispatcher, &mut memory, "/mydir/myfile/").0,
        enotdir
    );
    assert_eq!(
        call_x86_lstat(&mut dispatcher, &mut memory, "/mydir/myfile/").0,
        enotdir
    );
    assert_eq!(
        call_x86_newfstatat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/mydir/myfile/",
            0
        )
        .0,
        enotdir
    );

    // Trailing slash on dir: /mydir/
    let dir_fd = call_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/",
        LINUX_O_RDONLY,
    );
    assert!(dir_fd >= 0, "openat /mydir/ should succeed");
    lane_syscall(
        &mut dispatcher,
        &mut memory,
        57,
        [dir_fd as u64, 0, 0, 0, 0, 0],
    );
    let (rc, mode) = call_newfstatat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, "/mydir/", 0);
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o040000, "must be S_IFDIR");
    let (rc, mode) = call_statx(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, "/mydir/", 0);
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o040000, "must be S_IFDIR");
    let (rc, mode) = call_x86_stat(&mut dispatcher, &mut memory, "/mydir/");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o040000, "must be S_IFDIR");
    let (rc, mode) = call_x86_lstat(&mut dispatcher, &mut memory, "/mydir/");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o040000, "must be S_IFDIR");
    let (rc, mode) =
        call_x86_newfstatat(&mut dispatcher, &mut memory, LINUX_AT_FDCWD, "/mydir/", 0);
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o040000, "must be S_IFDIR");

    // 3. /proc/self/... synthetic path: /proc/self/status
    let proc_fd = call_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/proc/self/status",
        LINUX_O_RDONLY,
    );
    assert!(proc_fd >= 0, "openat /proc/self/status should succeed");
    lane_syscall(
        &mut dispatcher,
        &mut memory,
        57,
        [proc_fd as u64, 0, 0, 0, 0, 0],
    );
    let (rc, mode) = call_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/proc/self/status",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_statx(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/proc/self/status",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_stat(&mut dispatcher, &mut memory, "/proc/self/status");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_lstat(&mut dispatcher, &mut memory, "/proc/self/status");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/proc/self/status",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);

    // 4. Escape above rootfs: /../../mydir/myfile (clamped to /mydir/myfile)
    let esc_fd = call_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/../../mydir/myfile",
        LINUX_O_RDONLY,
    );
    assert!(esc_fd >= 0, "openat /../../mydir/myfile should succeed");
    lane_syscall(
        &mut dispatcher,
        &mut memory,
        57,
        [esc_fd as u64, 0, 0, 0, 0, 0],
    );
    let (rc, mode) = call_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/../../mydir/myfile",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_statx(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/../../mydir/myfile",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_stat(&mut dispatcher, &mut memory, "/../../mydir/myfile");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_lstat(&mut dispatcher, &mut memory, "/../../mydir/myfile");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);
    let (rc, mode) = call_x86_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/../../mydir/myfile",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o100000);

    // 5. AT_SYMLINK_NOFOLLOW on a symlinked dir: /mydir/dirsym -> /mydir
    // Under AT_SYMLINK_NOFOLLOW: reports S_IFLNK
    let (rc, mode) = call_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        crate::linux_abi::LINUX_AT_SYMLINK_NOFOLLOW,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o120000,
        "newfstatat NOFOLLOW must report S_IFLNK"
    );
    let (rc, mode) = call_statx(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        crate::linux_abi::LINUX_AT_SYMLINK_NOFOLLOW,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o120000,
        "statx NOFOLLOW must report S_IFLNK"
    );
    let (rc, mode) = call_x86_lstat(&mut dispatcher, &mut memory, "/mydir/dirsym");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o120000, "x86_lstat must report S_IFLNK");
    let (rc, mode) = call_x86_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        crate::linux_abi::LINUX_AT_SYMLINK_NOFOLLOW,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o120000,
        "x86_newfstatat NOFOLLOW must report S_IFLNK"
    );
    // openat with O_NOFOLLOW on symlink to dir reports ELOOP
    assert_eq!(
        call_openat(
            &mut dispatcher,
            &mut memory,
            LINUX_AT_FDCWD,
            "/mydir/dirsym",
            LINUX_O_RDONLY | carrick_abi::LINUX_O_NOFOLLOW
        ),
        eloop,
        "openat O_NOFOLLOW on symlink to dir must report ELOOP"
    );

    // Without NOFOLLOW: reports S_IFDIR
    let (rc, mode) = call_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o040000,
        "newfstatat following must report S_IFDIR"
    );
    let (rc, mode) = call_statx(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o040000,
        "statx following must report S_IFDIR"
    );
    let (rc, mode) = call_x86_stat(&mut dispatcher, &mut memory, "/mydir/dirsym");
    assert_eq!(rc, 0);
    assert_eq!(mode & 0o170000, 0o040000, "x86_stat must report S_IFDIR");
    let (rc, mode) = call_x86_newfstatat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        0,
    );
    assert_eq!(rc, 0);
    assert_eq!(
        mode & 0o170000,
        0o040000,
        "x86_newfstatat following must report S_IFDIR"
    );
    let open_follow_fd = call_openat(
        &mut dispatcher,
        &mut memory,
        LINUX_AT_FDCWD,
        "/mydir/dirsym",
        LINUX_O_RDONLY,
    );
    assert!(
        open_follow_fd >= 0,
        "openat following symlink to dir should succeed"
    );
    lane_syscall(
        &mut dispatcher,
        &mut memory,
        57,
        [open_follow_fd as u64, 0, 0, 0, 0, 0],
    );
}

struct FsViewFixture {
    fs: FsState,
    file_authority: RwLock<Option<Arc<crate::file_authority::FileAuthorityRun>>>,
    io: RuntimeIo,
    mm_binding: Arc<DispatchMmBinding>,
    proc: Mutex<proc::ProcState>,
    kernel_binding: RwLock<crate::kernel::KernelTaskBinding>,
    network: Arc<crate::network::RuntimeNetwork>,
    page_geometry: crate::page_profile::PageGeometry,
    task_context: crate::kernel::KernelContext,
    seccomp: crate::seccomp::SeccompState,
}

impl FsViewFixture {
    fn new() -> Self {
        let (kernel_binding, mm_id) = crate::dispatch::kernel_context::bootstrap_one_task_binding(
            std::sync::Arc::new(carrick_hal::NullHostSignalBridge::default()),
        );
        let task_context = kernel_binding
            .capture(crate::kernel::LinuxTid::for_task_leader(
                kernel_binding.task_id(),
            ))
            .expect("fixture kernel context");
        let mm_authority = Arc::new(DispatchMmAuthority::new(mm_id));
        Self {
            fs: FsState::new_with_host_resolver(None, None),
            file_authority: RwLock::new(None),
            io: RuntimeIo::new(),
            mm_binding: DispatchMmBinding::new(mm_authority),
            proc: Mutex::new(proc::ProcState::new()),
            kernel_binding: RwLock::new(kernel_binding),
            network: Arc::new(crate::network::RuntimeNetwork::host_default()),
            page_geometry: crate::page_profile::PageGeometry {
                host_page_size: crate::page_profile::DEFAULT_LINUX_PAGE_SIZE,
                linux_page_size: crate::page_profile::DEFAULT_LINUX_PAGE_SIZE,
                native_profile: None,
            },
            task_context,
            seccomp: crate::seccomp::SeccompState::default(),
        }
    }

    fn view(&self) -> FsView<'_> {
        FsView {
            native_path_bases: [None, None],
            resolve_observations: std::cell::RefCell::default(),
            fs: &self.fs,
            file_authority: &self.file_authority,
            io: &self.io,
            mm_binding: &self.mm_binding,
            proc: &self.proc,
            kernel_binding: &self.kernel_binding,
            network: &self.network,
            page_geometry: self.page_geometry,
            sysv: None,
            exec_host_fs_fallback: false,
            cross: self,
            seccomp: &self.seccomp,
            observers: None,
            interceptors_active: false,
        }
    }
}

impl FsCrossSubsystem for FsViewFixture {
    fn host_signal(&self) -> &dyn carrick_hal::HostSignalBridge {
        // A zero-sized `const`, not a `static`: `&CONST` promotes to a
        // `'static` borrow and there is no process-global state to ledger.
        const NULL_HOST_SIGNAL: carrick_hal::NullHostSignalBridge =
            carrick_hal::NullHostSignalBridge::new();
        &NULL_HOST_SIGNAL
    }
    fn captured_fs_context(&self) -> Arc<crate::kernel::FsContext> {
        self.task_context.resources().fs_context()
    }
    fn captured_file_table(&self) -> Arc<crate::kernel::FileTable> {
        self.task_context.resources().files()
    }
    #[track_caller]
    fn captured_mm(&self) -> Arc<crate::kernel::Mm> {
        self.task_context.shared().mm()
    }
    fn cred_snapshot(&self) -> Arc<crate::kernel::Credentials> {
        self.task_context.resources().credentials()
    }
    fn cwd(&self) -> String {
        self.task_context.resources().fs_context().cwd()
    }
    fn mem_snapshot(&self) -> crate::dispatch::mem::MemState {
        crate::dispatch::mem::MemState::new()
    }
    fn identity_pid(&self) -> u32 {
        1
    }
    fn sysvipc_shm_table(&self) -> String {
        String::from(
            "       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n",
        )
    }
    fn sysvipc_sem_table(&self) -> String {
        String::from(
            "       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n",
        )
    }
    fn sysvipc_msg_table(&self) -> String {
        String::from(
            "       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n",
        )
    }
    fn captured_slot_authority(
        &self,
        fd: i32,
    ) -> Option<crate::kernel::objects::FileSlotAuthority> {
        let number = crate::kernel::FileSlotNumber::for_open_fd(fd).ok()?;
        self.captured_file_table().capture_slot_authority(number)
    }
}

#[test]
fn fs_view_direct_construction_and_operations() {
    let fixture = FsViewFixture::new();
    let view = fixture.view();

    // 1. Directory anchor resolution without a SyscallDispatcher
    let anchor = view
        .openat2_anchor_for_dirfd(carrick_abi::LINUX_AT_FDCWD as u64)
        .expect("openat2 anchor for AT_FDCWD");
    assert_eq!(anchor, "/");

    // 2. Duplicate stdio fd directly through FsView
    let dup_outcome = view.duplicate_fd(0, 0, 0);
    let new_fd = match dup_outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("expected returned fd, got {:?}", other),
    };
    assert!(
        new_fd >= 3,
        "duped fd must be allocated at or above 3, got {}",
        new_fd
    );
    assert!(view.fd_table_contains(new_fd));

    // 3. Stat the duped fd through FsView
    let stat = view
        .fd_stat_record(new_fd)
        .expect("fd_stat_record on duped fd");
    assert!(stat.mode != 0);

    // 4. Duplicate again with min_fd constraint
    let dup2_outcome = view.duplicate_fd(new_fd, 10, 0);
    let new_fd2 = match dup2_outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("expected returned fd, got {:?}", other),
    };
    assert!(new_fd2 >= 10, "duped fd must be >= 10, got {}", new_fd2);
    assert!(view.fd_table_contains(new_fd2));

    // 5. Test SyscallCtx handlers directly on FsView without SyscallDispatcher
    let context = view.capture_one_task_context().expect("context");
    let reporter = carrick_observability::compat::CompatReporter::default();
    let mut memory = crate::dispatch::LinearMemory::new(0, vec![0; 64]);

    // Test dup handler on FsView
    let mut dup_req = crate::dispatch::SyscallCtx {
        host_wait: None,
        kernel: &context,
        request: crate::dispatch::SyscallRequest::new(
            23, // dup
            crate::dispatch::SyscallArgs::from([new_fd as u64, 0, 0, 0, 0, 0]),
        ),
        memory: &mut memory,
        reporter: &reporter,
        thread: None,
        execution_lease: None,
        mm_executor: None,
    };
    let handler_dup_outcome = resources::with_captured_resources(&context, || {
        view.dup(&mut dup_req).expect("dup handler on FsView")
    });
    let new_fd3 = match handler_dup_outcome {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("expected returned fd from dup handler, got {:?}", other),
    };
    assert!(new_fd3 >= 3);
    assert!(view.fd_table_contains(new_fd3));

    // Test close handler on FsView
    let mut close_req = crate::dispatch::SyscallCtx {
        host_wait: None,
        kernel: &context,
        request: crate::dispatch::SyscallRequest::new(
            57, // close
            crate::dispatch::SyscallArgs::from([new_fd3 as u64, 0, 0, 0, 0, 0]),
        ),
        memory: &mut memory,
        reporter: &reporter,
        thread: None,
        execution_lease: None,
        mm_executor: None,
    };
    let handler_close_outcome = resources::with_captured_resources(&context, || {
        view.close(&mut close_req).expect("close handler on FsView")
    });
    assert_eq!(
        handler_close_outcome,
        DispatchOutcome::Returned { value: 0 }
    );
    assert!(!view.fd_table_contains(new_fd3));

    // 6. Read a pending signal directly through standalone FsView (no SyscallDispatcher)
    let sig_mask = carrick_abi::SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGUSR1);
    let tid = crate::thread::ThreadId::from_wire_key(context.thread().key().tid.raw() as i32);
    context.shared().pending_signals().enqueue_standard(
        crate::kernel::LinuxSignal::for_signal_number(crate::linux_abi::LINUX_SIGUSR1).unwrap(),
        None,
    );
    let mut sfd_mem = crate::dispatch::LinearMemory::new(0x1000, vec![0u8; 128]);
    assert_eq!(
        view.read_signalfd(&context, &mut sfd_mem, 0x1000, 128, sig_mask, tid),
        DispatchOutcome::Returned { value: 128 },
    );
    let ssi_signo = u32::from_le_bytes(sfd_mem.read_bytes(0x1000, 4).unwrap().try_into().unwrap());
    assert_eq!(ssi_signo, crate::linux_abi::LINUX_SIGUSR1 as u32);
    assert_eq!(
        view.read_signalfd(&context, &mut sfd_mem, 0x1000, 128, sig_mask, tid),
        DispatchOutcome::errno(LINUX_EAGAIN),
    );
}

#[test]
fn close_borrows_sibling_exact_claim_instead_of_returning_ebusy() {
    let dispatcher = Arc::new(SyscallDispatcher::new());
    let context = dispatcher
        .capture_one_task_context()
        .expect("root task context");
    let old = Arc::new(RwLock::new(OpenDescription::SyntheticFile {
        base: OpenDescriptionBase::new(LINUX_O_RDONLY),
        path: "/close-race-old".to_owned(),
        contents: Vec::new(),
        offset: 0,
        origin: carrick_vfs::SyntheticOrigin::Blob,
    }));
    let old = OpenFile::from_open_description_with_status_flags(old, LINUX_O_RDONLY, 0);
    let fd = dispatcher
        .install_fd_at_or_above(5, old)
        .expect("install close target");
    assert_eq!(fd, 5);

    // Force close through its epoll-detach reservation path. The owner need
    // not contain a live interest for this race: the target's reverse edge is
    // the fact that makes close protect the descriptor number while detaching.
    let old_description = dispatcher.open_file(fd).unwrap().description;
    let epoll_owner = Arc::new(crate::kernel::FileDescription::epoll(
        context
            .kernel()
            .object_ids()
            .file_description_id()
            .expect("epoll description ID"),
    ));
    old_description.register_epoll_owner(&epoll_owner, fd);
    let replacement = Arc::new(crate::kernel::FileDescription::regular(
        context
            .kernel()
            .object_ids()
            .file_description_id()
            .expect("replacement description ID"),
    ));
    drop(context);

    let files = dispatcher.captured_file_table();
    let (claim_held_tx, claim_held_rx) = std::sync::mpsc::sync_channel(1);
    let (commit_tx, commit_rx) = std::sync::mpsc::sync_channel(1);
    let (commit_done_tx, commit_done_rx) = std::sync::mpsc::sync_channel(1);
    let claiming_files = Arc::clone(&files);
    let claimant = std::thread::spawn(move || {
        let claim = claiming_files
            .reserve_exact_target(fd, 64)
            .expect("sibling dup2 exact claim");
        claim_held_tx.send(()).expect("publish held claim");
        commit_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("close must finish while claim remains held");
        let result = claim.commit(crate::kernel::FileSlot::new(replacement, 0));
        commit_done_tx.send(result).expect("publish dup2 commit");
    });
    claim_held_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("sibling claimed fd 5");

    let (close_done_tx, close_done_rx) = std::sync::mpsc::sync_channel(1);
    let closing_dispatcher = Arc::clone(&dispatcher);
    let closer = std::thread::spawn(move || {
        let context = closing_dispatcher
            .capture_one_task_context()
            .expect("close task context");
        let reporter = CompatReporter::default();
        let mut memory = LinearMemory::new(0, vec![0; 64]);
        let view = closing_dispatcher.fs_view();
        let mut request = SyscallCtx {
            host_wait: None,
            kernel: &context,
            request: SyscallRequest::new(57, SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0])),
            memory: &mut memory,
            reporter: &reporter,
            thread: None,
            execution_lease: None,
            mm_executor: None,
        };
        let outcome = resources::with_captured_resources(&context, || {
            view.close(&mut request).expect("close handler")
        });
        close_done_tx.send(outcome).expect("publish close outcome");
    });

    let close_outcome = close_done_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("close must not wait for the sibling exact claim");
    let claim_survived_close = files.is_slot_reserved(fd);
    let fd_closed_before_dup2_commit = !dispatcher.fd_is_valid(fd);
    commit_tx.send(()).expect("allow sibling dup2 commit");
    let dup2_commit = commit_done_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("sibling dup2 commit must complete");
    closer.join().expect("close thread");
    claimant.join().expect("dup2 claimant thread");

    assert_eq!(close_outcome, DispatchOutcome::Returned { value: 0 });
    assert!(claim_survived_close, "close must borrow the exact claim");
    assert!(
        fd_closed_before_dup2_commit,
        "close must remove the old slot"
    );
    assert!(
        dup2_commit.expect("dup2 claim remains authentic").is_none(),
        "close linearizes before the sibling dup2 install"
    );
    assert!(dispatcher.fd_is_valid(fd));
}

#[test]
fn fcntl_f_created_query_semantics() {
    let mut rig = SpliceTestRig::new(0x10000);

    let open =
        |rig: &mut SpliceTestRig, path_addr: u64, path: &[u8], flags: u64, mode: u64| -> u64 {
            rig.memory.write_bytes(path_addr, path).unwrap();
            match rig.run(
                SpliceTestRig::SYS_OPENAT,
                [LINUX_AT_FDCWD, path_addr, flags, mode, 0, 0],
            ) {
                DispatchOutcome::Returned { value } => value as u64,
                other => panic!("open {path:?} failed: {other:?}"),
            }
        };

    let fcntl_created_query = |rig: &mut SpliceTestRig, fd: u64| -> DispatchOutcome {
        rig.run(
            SpliceTestRig::SYS_FCNTL,
            [fd, LINUX_F_CREATED_QUERY, 0, 0, 0, 0],
        )
    };

    // Case 1: open existing /dev/null without O_CREAT -> F_CREATED_QUERY must return 0.
    let dev_null_fd = open(
        &mut rig,
        0x4200,
        b"/dev/null\0",
        LINUX_O_RDONLY | LINUX_O_CLOEXEC,
        0,
    );
    assert_eq!(
        fcntl_created_query(&mut rig, dev_null_fd),
        DispatchOutcome::Returned { value: 0 },
        "/dev/null open must report not created",
    );
    rig.close(dev_null_fd);

    // Case 2: open new file with O_CREAT that actually creates it -> F_CREATED_QUERY must return 1.
    let new_path = b"/created_query_test.txt\0";
    let creator_fd = open(
        &mut rig,
        0x4200,
        new_path,
        LINUX_O_CREAT | LINUX_O_RDONLY | LINUX_O_CLOEXEC,
        0o600,
    );
    assert_eq!(
        fcntl_created_query(&mut rig, creator_fd),
        DispatchOutcome::Returned { value: 1 },
        "new file creation open must report created",
    );

    // Case 3: dup alias of creator fd shares the open file description -> returns 1.
    let dup_fd = match rig.run(
        SpliceTestRig::SYS_FCNTL,
        [creator_fd, LINUX_F_DUPFD, 0, 0, 0, 0],
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("dup failed: {other:?}"),
    };
    assert_eq!(
        fcntl_created_query(&mut rig, dup_fd),
        DispatchOutcome::Returned { value: 1 },
        "dup alias must inherit created provenance from shared description",
    );
    rig.close(dup_fd);

    // Case 4: reopen now-existing file WITHOUT O_CREAT -> F_CREATED_QUERY must return 0.
    let reopen_fd = open(
        &mut rig,
        0x4200,
        new_path,
        LINUX_O_RDONLY | LINUX_O_CLOEXEC,
        0,
    );
    assert_eq!(
        fcntl_created_query(&mut rig, reopen_fd),
        DispatchOutcome::Returned { value: 0 },
        "reopening existing file without O_CREAT must report not created",
    );
    rig.close(reopen_fd);

    // Case 5: reopen now-existing file WITH O_CREAT -> F_CREATED_QUERY must return 0 (not created).
    let reopen_creat_fd = open(
        &mut rig,
        0x4200,
        new_path,
        LINUX_O_CREAT | LINUX_O_RDONLY | LINUX_O_CLOEXEC,
        0o600,
    );
    assert_eq!(
        fcntl_created_query(&mut rig, reopen_creat_fd),
        DispatchOutcome::Returned { value: 0 },
        "reopening existing file with O_CREAT must report not created",
    );
    rig.close(reopen_creat_fd);

    // Case 6: closed fd must return EBADF.
    rig.close(creator_fd);
    assert_eq!(
        fcntl_created_query(&mut rig, creator_fd),
        DispatchOutcome::errno(LINUX_EBADF),
        "closed fd must return EBADF",
    );

    // Case 7: invalid fd must return EBADF.
    assert_eq!(
        fcntl_created_query(&mut rig, (-1i64) as u64),
        DispatchOutcome::errno(LINUX_EBADF),
        "negative fd must return EBADF",
    );
    assert_eq!(
        fcntl_created_query(&mut rig, 999),
        DispatchOutcome::errno(LINUX_EBADF),
        "unallocated high fd must return EBADF",
    );
}

fn test_host_write_ranges() -> [carrick_guest_mem::HostWriteRange; 2] {
    [0x1000, 0x5000].map(|address| carrick_guest_mem::HostWriteRange {
        guest: carrick_guest_mem::GuestVa::new(address),
        len: 0x1000,
        host: carrick_guest_mem::HostVa::new(address as usize),
    })
}

/// A current-MM test memory with one page range the guest cannot write:
/// the VM-free stand-in for a `PROT_READ` destination page. Reads and the
/// writable remainder go straight to the underlying [`LinearMemory`].
struct ReadOnlyWindow {
    inner: LinearMemory,
    denied: std::ops::Range<u64>,
}

impl GuestMemory for ReadOnlyWindow {
    fn guest_range_is_writable(
        &self,
        address: u64,
        length: usize,
    ) -> Result<bool, carrick_el1_abi::PortalOwnerWait> {
        let end = address.saturating_add(length as u64);
        if length > 0 && address < self.denied.end && end > self.denied.start {
            return Ok(false);
        }
        self.inner.guest_range_is_writable(address, length)
    }

    fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
        self.inner.read_bytes_raw(address, length)
    }

    fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
        let end = address + bytes.len() as u64;
        if address < self.denied.end && end > self.denied.start {
            return Err(MemoryError::OutOfBounds {
                address,
                length: bytes.len(),
            });
        }
        self.inner.write_bytes_raw(address, bytes)
    }
}

impl CurrentMmMemory for ReadOnlyWindow {}

/// A host regular file holding `content`, installed as a guest fd, plus the
/// raw host fd so a test can observe the shared open-file offset directly.
fn host_file_fixture(content: &[u8]) -> (SyscallDispatcher, i32, i32) {
    use std::io::Write;
    use std::os::fd::IntoRawFd;

    let mut file = tempfile::tempfile().unwrap();
    file.write_all(content).unwrap();
    let raw = file.into_raw_fd();
    let dispatcher = SyscallDispatcher::new();
    let fd = dispatcher
        .install_fd_at_or_above(
            3,
            OpenFile::from_open_description_with_status_flags(
                Arc::new(RwLock::new(OpenDescription::HostFile {
                    host_fd: HostFdRef::new(raw),
                    metadata: RootFsMetadata {
                        path: "/readonly-destination".into(),
                        kind: RootFsEntryKind::File,
                        mode: 0o600,
                        size: content.len(),
                    },
                    base: OpenDescriptionBase::new(LINUX_O_RDONLY),
                    writable: false,
                })),
                LINUX_O_RDONLY,
                0,
            ),
        )
        .unwrap();
    (dispatcher, fd, raw)
}

fn host_offset(raw: i32) -> i64 {
    // SAFETY: `raw` is a live host fd owned by the fixture's HostFdRef.
    unsafe { libc::lseek(raw, 0, libc::SEEK_CUR) as i64 }
}

/// Linux `read(2)`/`readv(2)` on a regular file advance the offset only by
/// the bytes actually delivered to user memory. A destination the guest
/// cannot write yields `EFAULT` with the offset untouched, and a partially
/// writable destination yields the delivered prefix with the offset advanced
/// by exactly that much. The signed `syscall_write_destinations` fixture
/// recorded Carrick advancing 8192 -> 8196 on the `EFAULT` case while native
/// Linux left it at 8192.
mod readonly_destination_offsets {
    use super::*;

    const MEM_BASE: u64 = 0x1_0000;
    const IOV_ADDR: u64 = 0x1_0000;
    const WRITABLE_PAGE: u64 = 0x1_2000;
    const READONLY_PAGE: u64 = 0x1_3000;
    const FILE_OFFSET: i64 = 8192;

    fn memory() -> ReadOnlyWindow {
        ReadOnlyWindow {
            inner: LinearMemory::new(MEM_BASE, vec![0; 0x8000]),
            denied: READONLY_PAGE..READONLY_PAGE + 4096,
        }
    }

    fn content() -> Vec<u8> {
        (0..16384u32).map(|i| (i % 251) as u8).collect()
    }

    fn call(
        dispatcher: &SyscallDispatcher,
        nr: u64,
        args: [u64; 6],
        memory: &mut ReadOnlyWindow,
    ) -> DispatchOutcome {
        let ctx = dispatcher.capture_one_task_context().unwrap();
        dispatcher
            .dispatch_normalized(
                &ctx,
                SyscallRequest::new(nr, SyscallArgs::from(args)),
                memory,
                &CompatReporter::default(),
                None,
            )
            .expect("claimed")
            .expect("outcome")
    }

    fn iovecs(memory: &mut ReadOnlyWindow, iov: &[LinuxIovec]) {
        for (i, entry) in iov.iter().enumerate() {
            write_kernel_struct_raw(&mut memory.inner, IOV_ADDR + 16 * i as u64, entry)
                .expect("write iov");
        }
    }

    #[test]
    fn readv_efault_into_readonly_destination_preserves_host_file_offset() {
        let (dispatcher, fd, raw) = host_file_fixture(&content());
        let mut memory = memory();
        assert_eq!(
            call(
                &dispatcher,
                62,
                [fd as u64, FILE_OFFSET as u64, 0, 0, 0, 0],
                &mut memory
            ),
            DispatchOutcome::Returned { value: FILE_OFFSET }
        );
        iovecs(
            &mut memory,
            &[LinuxIovec {
                iov_base: READONLY_PAGE,
                iov_len: 4,
            }],
        );
        assert_eq!(
            call(
                &dispatcher,
                65,
                [fd as u64, IOV_ADDR, 1, 0, 0, 0],
                &mut memory
            ),
            DispatchOutcome::errno(LINUX_EFAULT)
        );
        assert_eq!(
            host_offset(raw),
            FILE_OFFSET,
            "EFAULT must not consume input"
        );
    }

    #[test]
    fn read_efault_into_readonly_destination_preserves_host_file_offset() {
        let (dispatcher, fd, raw) = host_file_fixture(&content());
        let mut memory = memory();
        call(
            &dispatcher,
            62,
            [fd as u64, FILE_OFFSET as u64, 0, 0, 0, 0],
            &mut memory,
        );
        assert_eq!(
            call(
                &dispatcher,
                63,
                [fd as u64, READONLY_PAGE, 4, 0, 0, 0],
                &mut memory
            ),
            DispatchOutcome::errno(LINUX_EFAULT)
        );
        assert_eq!(
            host_offset(raw),
            FILE_OFFSET,
            "EFAULT must not consume input"
        );
    }

    #[test]
    fn readv_partial_delivery_advances_offset_by_delivered_bytes_only() {
        let (dispatcher, fd, raw) = host_file_fixture(&content());
        let mut memory = memory();
        call(
            &dispatcher,
            62,
            [fd as u64, FILE_OFFSET as u64, 0, 0, 0, 0],
            &mut memory,
        );
        iovecs(
            &mut memory,
            &[
                LinuxIovec {
                    iov_base: WRITABLE_PAGE,
                    iov_len: 16,
                },
                LinuxIovec {
                    iov_base: READONLY_PAGE,
                    iov_len: 16,
                },
            ],
        );
        assert_eq!(
            call(
                &dispatcher,
                65,
                [fd as u64, IOV_ADDR, 2, 0, 0, 0],
                &mut memory
            ),
            DispatchOutcome::Returned { value: 16 }
        );
        assert_eq!(
            memory.read_bytes(WRITABLE_PAGE, 16).unwrap(),
            content()[FILE_OFFSET as usize..FILE_OFFSET as usize + 16]
        );
        assert_eq!(host_offset(raw), FILE_OFFSET + 16);
    }

    #[test]
    fn read_delivers_writable_page_prefix_before_readonly_page() {
        let (dispatcher, fd, raw) = host_file_fixture(&content());
        let mut memory = memory();
        call(
            &dispatcher,
            62,
            [fd as u64, FILE_OFFSET as u64, 0, 0, 0, 0],
            &mut memory,
        );
        assert_eq!(
            call(
                &dispatcher,
                63,
                [fd as u64, WRITABLE_PAGE, 8192, 0, 0, 0],
                &mut memory
            ),
            DispatchOutcome::Returned { value: 4096 }
        );
        assert_eq!(
            memory.read_bytes(WRITABLE_PAGE, 4096).unwrap(),
            content()[FILE_OFFSET as usize..FILE_OFFSET as usize + 4096]
        );
        assert_eq!(host_offset(raw), FILE_OFFSET + 4096);
    }

    #[cfg(target_os = "macos")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct ParsedDirent {
        ino: u64,
        off: i64,
        reclen: u16,
        typ: u8,
        name: String,
    }

    #[cfg(target_os = "macos")]
    fn parse_dirents(buf: &[u8]) -> Vec<ParsedDirent> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset + 19 <= buf.len() {
            let ino = u64::from_ne_bytes(buf[offset..offset + 8].try_into().unwrap());
            let off = i64::from_ne_bytes(buf[offset + 8..offset + 16].try_into().unwrap());
            let reclen = u16::from_ne_bytes(buf[offset + 16..offset + 18].try_into().unwrap());
            let typ = buf[offset + 18];
            if reclen == 0 || offset + reclen as usize > buf.len() {
                break;
            }
            let name_bytes = &buf[offset + 19..offset + reclen as usize];
            let name_end = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
            out.push(ParsedDirent {
                ino,
                off,
                reclen,
                typ,
                name,
            });
            offset += reclen as usize;
        }
        out
    }

    mod serial_host {
        #[cfg(target_os = "macos")]
        use super::*;

        #[cfg(target_os = "macos")]
        fn setup_layered_dir_fixture(
            name: &str,
            count: usize,
        ) -> (tempfile::TempDir, tempfile::TempDir, SyscallDispatcher) {
            let lower = tempfile::tempdir().unwrap();
            let upper = tempfile::tempdir().unwrap();
            let lower_dir = lower.path().join(name.trim_start_matches('/'));
            std::fs::create_dir_all(&lower_dir).unwrap();
            let half = count / 2;
            for i in 0..half {
                std::fs::write(lower_dir.join(format!("entry_{i:04}.txt")), b"lower").unwrap();
            }
            std::fs::write(lower_dir.join("whiteout_target.txt"), b"hidden").unwrap();

            let rootfs = RootFs::from_immutable_host_dir(lower.path()).unwrap();
            let overlay = carrick_vfs::fs_backend::HostFsBackend::from_path(upper.path()).unwrap();
            overlay.make_dir(name).unwrap();
            overlay
                .mark_deleted(&format!("{name}/whiteout_target.txt"))
                .unwrap();
            for i in half..count {
                overlay
                    .set_file_contents(&format!("{name}/entry_{i:04}.txt"), b"upper".to_vec())
                    .unwrap();
            }

            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.set_fs_backend(Box::new(overlay));
            dispatcher.set_rootfs_layer(rootfs);
            (lower, upper, dispatcher)
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn test_getdents64_structural_budget_10_100_1000_entries() {
            for count in [10, 100, 1000] {
                let dir_name = format!("/dir_{count}");
                let (_lower, _upper, mut dispatcher) = setup_layered_dir_fixture(&dir_name, count);
                let mut memory = LinearMemory::new(0x4000, vec![0; 0x100000]);

                let dir_fd = lane_openat(
                    &mut dispatcher,
                    &mut memory,
                    LINUX_AT_FDCWD,
                    &dir_name,
                    LINUX_O_DIRECTORY,
                );
                assert!(dir_fd >= 0, "open directory {dir_name} failed: {dir_fd}");

                let buf_addr = 0x10000;
                let chunk_size = 128u64;

                // Call 1: initial listing materialization and first chunk.
                carrick_vfs::fs_backend::reset_test_host_readdir_count();
                carrick_vfs::fs_backend::reset_test_host_stat_count();
                carrick_vfs::fs_backend::reset_test_layer_merge_count();

                let n1 = lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    61,
                    [dir_fd as u64, buf_addr, chunk_size, 0, 0, 0],
                );
                assert!(n1 > 0, "Call 1 getdents64 must return bytes, got {n1}");

                let readdir1 = carrick_vfs::fs_backend::test_host_readdir_count();
                let stat1 = carrick_vfs::fs_backend::test_host_stat_count();
                let merge1 = carrick_vfs::fs_backend::test_layer_merge_count();
                assert!(
                    readdir1 <= 2,
                    "count={count}: Call 1 must issue at most 2 host readdir calls (upper + lower), got {readdir1}"
                );
                assert_eq!(
                    stat1, 0,
                    "count={count}: Call 1 must issue 0 host stats, got {stat1}"
                );
                assert_eq!(
                    merge1, 1,
                    "count={count}: Call 1 must perform exactly 1 layer merge, got {merge1}"
                );

                let bytes1 = memory.read_bytes(buf_addr, n1 as usize).unwrap();
                let entries1 = parse_dirents(&bytes1);
                assert!(
                    entries1.len() >= 2,
                    "count={count}: Call 1 must return at least . and .."
                );
                assert_eq!(entries1[0].name, ".");
                assert_eq!(entries1[1].name, "..");
                for e in &entries1 {
                    assert_ne!(
                        e.name, "whiteout_target.txt",
                        "count={count}: whiteout target must be hidden"
                    );
                }

                // Call 2: cursor continuation over the snapshot.
                carrick_vfs::fs_backend::reset_test_host_readdir_count();
                carrick_vfs::fs_backend::reset_test_host_stat_count();
                carrick_vfs::fs_backend::reset_test_layer_merge_count();

                let (n2, alloc_stats2) = crate::dispatch::allocation_meter::measure_stats(|| {
                    lane_syscall(
                        &mut dispatcher,
                        &mut memory,
                        61,
                        [dir_fd as u64, buf_addr, chunk_size, 0, 0, 0],
                    )
                });
                assert!(n2 > 0, "Call 2 getdents64 must return bytes, got {n2}");

                let readdir2 = carrick_vfs::fs_backend::test_host_readdir_count();
                let stat2 = carrick_vfs::fs_backend::test_host_stat_count();
                let merge2 = carrick_vfs::fs_backend::test_layer_merge_count();
                assert_eq!(
                    readdir2, 0,
                    "count={count}: Call 2 must issue 0 host readdir calls, got {readdir2}"
                );
                assert_eq!(
                    stat2, 0,
                    "count={count}: Call 2 must issue 0 host stats, got {stat2}"
                );
                assert_eq!(
                    merge2, 0,
                    "count={count}: Call 2 must issue 0 layer merges, got {merge2}"
                );

                let bytes2 = memory.read_bytes(buf_addr, n2 as usize).unwrap();
                let entries2 = parse_dirents(&bytes2);
                assert!(
                    !entries2.is_empty(),
                    "count={count}: Call 2 must yield entries"
                );
                let entries_count2 = entries2.len() as u64;
                // Budget requirement: allocations per entry must be 0 (no per-entry heap churn).
                // A fixed per-call buffer allocation of at most 1 is permitted if non-zero, but per-entry churn must be 0.
                let per_entry_allocs = alloc_stats2.calls.saturating_sub(1) / entries_count2;
                assert_eq!(
                    per_entry_allocs, 0,
                    "count={count}: Call 2 must have 0 heap allocations per entry, got {} calls for {} entries",
                    alloc_stats2.calls, entries_count2
                );

                // Drain remaining entries.
                let mut all_entries = entries1;
                all_entries.extend(entries2);
                loop {
                    carrick_vfs::fs_backend::reset_test_host_readdir_count();
                    carrick_vfs::fs_backend::reset_test_host_stat_count();
                    carrick_vfs::fs_backend::reset_test_layer_merge_count();

                    let n = lane_syscall(
                        &mut dispatcher,
                        &mut memory,
                        61,
                        [dir_fd as u64, buf_addr, chunk_size, 0, 0, 0],
                    );
                    assert!(n >= 0, "getdents64 drain failed: {n}");
                    assert_eq!(
                        carrick_vfs::fs_backend::test_host_readdir_count(),
                        0,
                        "drain must not re-list"
                    );
                    assert_eq!(
                        carrick_vfs::fs_backend::test_host_stat_count(),
                        0,
                        "drain must not stat"
                    );
                    assert_eq!(
                        carrick_vfs::fs_backend::test_layer_merge_count(),
                        0,
                        "drain must not re-merge"
                    );

                    if n == 0 {
                        break;
                    }
                    let bytes = memory.read_bytes(buf_addr, n as usize).unwrap();
                    all_entries.extend(parse_dirents(&bytes));
                }

                // Semantic check: total entries = count + 2 ('.' and '..').
                assert_eq!(
                    all_entries.len(),
                    count + 2,
                    "count={count}: expected {} entries, got {}",
                    count + 2,
                    all_entries.len()
                );
                assert_eq!(all_entries[0].name, ".");
                assert_eq!(all_entries[1].name, "..");
                let mut seen_names = std::collections::HashSet::new();
                for (idx, e) in all_entries.iter().enumerate() {
                    assert!(
                        seen_names.insert(e.name.clone()),
                        "count={count}: duplicate entry: {}",
                        e.name
                    );
                    assert_ne!(
                        e.name, "whiteout_target.txt",
                        "count={count}: whiteout target leaked into listing"
                    );
                    assert_eq!(
                        e.off,
                        (idx + 1) as i64,
                        "count={count}: d_off cursor mismatch at index {idx}"
                    );
                }

                // Cursors, seekdir, rewinddir test:
                // 1. Rewind to beginning: lseek(fd, 0, SEEK_SET)
                let rewind_res = lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    62,
                    [dir_fd as u64, 0, 0, 0, 0, 0],
                );
                assert_eq!(rewind_res, 0, "lseek(0, SEEK_SET) failed: {rewind_res}");

                // Read after rewind: verify stable ordering.
                let n_rewind = lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    61,
                    [dir_fd as u64, buf_addr, 0x80000, 0, 0, 0],
                );
                assert!(n_rewind > 0, "read after rewind failed: {n_rewind}");
                let rewind_bytes = memory.read_bytes(buf_addr, n_rewind as usize).unwrap();
                let rewind_entries = parse_dirents(&rewind_bytes);
                assert_eq!(
                    rewind_entries.len(),
                    all_entries.len(),
                    "count={count}: rewind must return all entries"
                );
                for (orig, rewound) in all_entries.iter().zip(rewind_entries.iter()) {
                    assert_eq!(
                        orig.name, rewound.name,
                        "count={count}: ordering must be stable after rewind"
                    );
                    assert_eq!(orig.off, rewound.off);
                }

                // 2. Seek to middle cursor: seekdir
                let mid_idx = all_entries.len() / 2;
                let mid_off = all_entries[mid_idx - 1].off;
                let seek_res = lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    62,
                    [dir_fd as u64, mid_off as u64, 0, 0, 0, 0],
                );
                assert_eq!(
                    seek_res, mid_off,
                    "lseek(mid_off, SEEK_SET) failed: {seek_res}"
                );

                let n_seek = lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    61,
                    [dir_fd as u64, buf_addr, 0x80000, 0, 0, 0],
                );
                assert!(n_seek > 0, "read after seekdir failed: {n_seek}");
                let seek_bytes = memory.read_bytes(buf_addr, n_seek as usize).unwrap();
                let seek_entries = parse_dirents(&seek_bytes);
                assert_eq!(
                    seek_entries[0].name, all_entries[mid_idx].name,
                    "count={count}: seekdir must resume at expected middle entry"
                );

                // Close dir_fd
                lane_syscall(
                    &mut dispatcher,
                    &mut memory,
                    57,
                    [dir_fd as u64, 0, 0, 0, 0, 0],
                );
            }
        }
    }
}

#[test]
fn owner_copyin_wait_retains_write_before_any_guest_result() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    struct SuspendedRead {
        wait: PortalOwnerWait,
        starts: Cell<usize>,
        resumes: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for SuspendedRead {
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            self.starts.set(self.starts.get() + 1);
            Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                wait: MemoryReadWait::Owner(self.wait),
                continuation: OwnedReadContinuation::new(b"preem".to_vec()),
            })))
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!("write preparation must only read its source")
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut prefix = continuation.take::<Vec<u8>>().expect("exact transfer");
            let resumed = self.resumes.get();
            self.resumes.set(resumed + 1);
            if resumed == 0 {
                assert_eq!(prefix, b"preem");
                prefix.extend_from_slice(b"ption");
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(prefix),
                })));
            }
            assert_eq!(prefix, b"preemption");
            prefix.extend_from_slice(b"-505");
            Ok(prefix)
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for SuspendedRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1505),
            None,
        )
        .unwrap();
    assert_ne!(root.thread().key(), sibling.thread().key());
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = SuspendedRead {
        wait,
        starts: Cell::new(0),
        resumes: Cell::new(0),
    };
    let original = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let make_file = |path: &str, contents: Arc<parking_lot::RwLock<carrick_vfs::SparseBuffer>>| {
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: path.to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        }
    };
    let fd = match dispatcher.install_fd(make_file("/original", Arc::clone(&original)), 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install original: {other:?}"),
    };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::WRITE.raw(),
        SyscallArgs::from([fd as u64, 0x200120, 14, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(first) = first else {
        panic!("owner suspension must retain write: {first:?}");
    };
    assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.starts.get(), 1);
    assert_eq!(original.read().len(), 0);

    let replacement = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let replacement_fd =
        match dispatcher.install_fd(make_file("/replacement", Arc::clone(&replacement)), 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("install replacement: {other:?}"),
        };
    assert_ne!(replacement_fd, fd);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
        "sibling must reuse the writer's numeric slot",
    );

    let resume = |pending, memory: &mut SuspendedRead| {
        dispatcher
            .resume_owned_write_copy_in(
                &root,
                request,
                pending,
                memory,
                &reporter,
                None,
                crate::dispatch::OrdinaryDispatchRoute {
                    host_wait: None,
                    lease: None,
                    mm_executor: None,
                },
            )
            .unwrap()
    };
    let second = resume(first, &mut memory);
    let DispatchOutcome::WriteCopyInSuspended(second) = second else {
        panic!("second owner wait must retain same operation: {second:?}");
    };
    assert_eq!(second.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(original.read().len(), 0);
    let final_outcome = resume(second, &mut memory);
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 14 });
    assert_eq!(original.read().read_range(0, 14), b"preemption-505");
    assert_eq!(replacement.read().len(), 0);
    assert_eq!(
        memory.starts.get(),
        1,
        "copy-in must not restart at byte zero"
    );
    assert_eq!(memory.resumes.get(), 2);
    assert!(sibling.task().thread(sibling.thread().key().tid).is_some());
}

#[test]
fn write_bad_pointer_still_returns_efault() {
    struct BadPointer;
    impl carrick_guest_mem::GuestMemory for BadPointer {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BadPointer {}
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &root,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::WRITE.raw(),
                    SyscallArgs::from([1, 0x200120, 14, 0, 0, 0])
                ),
                &mut BadPointer,
                &CompatReporter::default(),
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
}

#[test]
fn owner_copyin_wait_retains_writev_and_partial_iov_progress_across_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    const IOV_ADDR: u64 = 0x100000;
    const BUF0_ADDR: u64 = 0x200000;
    const BUF1_ADDR: u64 = 0x201000;

    struct VectoredSuspendedRead {
        wait: PortalOwnerWait,
        buf0_reads: Cell<usize>,
        buf1_starts: Cell<usize>,
        buf1_resumes: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for VectoredSuspendedRead {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match (address, length) {
                (IOV_ADDR, 16) => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF0_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&6_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (addr, 16) if addr == IOV_ADDR + 16 => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF1_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&10_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (BUF0_ADDR, 6) => {
                    self.buf0_reads.set(self.buf0_reads.get() + 1);
                    Ok(b"first-".to_vec())
                }
                (BUF1_ADDR, 10) => {
                    self.buf1_starts.set(self.buf1_starts.get() + 1);
                    Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                        wait: MemoryReadWait::Owner(self.wait),
                        continuation: OwnedReadContinuation::new(b"sec".to_vec()),
                    })))
                }
                _ => Err(MemoryError::OutOfBounds { address, length }),
            }
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut prefix = continuation.take::<Vec<u8>>().expect("exact transfer");
            let resumed = self.buf1_resumes.get();
            self.buf1_resumes.set(resumed + 1);
            if resumed == 0 {
                assert_eq!(prefix, b"sec");
                prefix.extend_from_slice(b"ond");
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(prefix),
                })));
            }
            assert_eq!(prefix, b"second");
            prefix.extend_from_slice(b"-510");
            Ok(prefix)
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for VectoredSuspendedRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1510),
            None,
        )
        .unwrap();
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = VectoredSuspendedRead {
        wait,
        buf0_reads: Cell::new(0),
        buf1_starts: Cell::new(0),
        buf1_resumes: Cell::new(0),
    };
    let original = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let replacement = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let make_file = |path: &str, contents: Arc<parking_lot::RwLock<carrick_vfs::SparseBuffer>>| {
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: path.to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        }
    };
    let fd = match dispatcher.install_fd(make_file("/original", Arc::clone(&original)), 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install original: {other:?}"),
    };
    let replacement_fd =
        match dispatcher.install_fd(make_file("/replacement", Arc::clone(&replacement)), 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("install replacement: {other:?}"),
        };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::WRITEV.raw(),
        SyscallArgs::from([fd as u64, IOV_ADDR, 2, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(first) = first else {
        panic!("writev owner suspension on second iovec must suspend: {first:?}");
    };
    assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.buf0_reads.get(), 1);
    assert_eq!(memory.buf1_starts.get(), 1);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let resume = |pending, memory: &mut VectoredSuspendedRead| {
        dispatcher
            .resume_owned_write_copy_in(
                &root,
                request,
                pending,
                memory,
                &reporter,
                None,
                crate::dispatch::OrdinaryDispatchRoute {
                    host_wait: None,
                    lease: None,
                    mm_executor: None,
                },
            )
            .unwrap()
    };
    let second = resume(first, &mut memory);
    let DispatchOutcome::WriteCopyInSuspended(second) = second else {
        panic!("second owner wait on writev must retain same operation: {second:?}");
    };
    assert_eq!(second.wait(), &MemoryReadWait::Owner(wait));
    let final_outcome = resume(second, &mut memory);
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 16 });
    assert_eq!(original.read().read_range(0, 16), b"first-second-510");
    assert_eq!(replacement.read().len(), 0);
    assert_eq!(
        memory.buf0_reads.get(),
        1,
        "completed first iovec must not be re-read or duplicated"
    );
    assert_eq!(memory.buf1_starts.get(), 1);
    assert_eq!(memory.buf1_resumes.get(), 2);
}

#[test]
fn writev_bad_pointer_still_returns_efault() {
    const IOV_ADDR: u64 = 0x100000;
    struct BadIovPayload;
    impl carrick_guest_mem::GuestMemory for BadIovPayload {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            if address == IOV_ADDR && length == 16 {
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&0x200000_u64.to_ne_bytes());
                bytes.extend_from_slice(&8_u64.to_ne_bytes());
                return Ok(bytes);
            }
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BadIovPayload {}
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    assert_eq!(
        dispatcher
            .dispatch(
                &root,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::WRITEV.raw(),
                    SyscallArgs::from([1, IOV_ADDR, 1, 0, 0, 0]),
                ),
                &mut BadIovPayload,
                &CompatReporter::default(),
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
}

#[test]
fn writev_spanning_iovec_writes_readable_prefix_on_fault() {
    const IOV_ADDR: u64 = 0x100000;
    const BUF_ADDR: u64 = 0x200003;
    const FULL_LEN: usize = 4093 + 64;

    struct SpanningIovMem {
        buf: Vec<u8>,
    }
    impl carrick_guest_mem::GuestMemory for SpanningIovMem {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            if address == IOV_ADDR && length == 16 {
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&BUF_ADDR.to_ne_bytes());
                bytes.extend_from_slice(&(FULL_LEN as u64).to_ne_bytes());
                return Ok(bytes);
            }
            let off = usize::try_from(
                address
                    .checked_sub(BUF_ADDR)
                    .ok_or(MemoryError::OutOfBounds { address, length })?,
            )
            .map_err(|_| MemoryError::OutOfBounds { address, length })?;
            let end = off
                .checked_add(length)
                .ok_or(MemoryError::OutOfBounds { address, length })?;
            self.buf
                .get(off..end)
                .map(|s| s.to_vec())
                .ok_or(MemoryError::OutOfBounds { address, length })
        }
        fn read_bytes_prefix(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            carrick_guest_mem::read_bytes_prefix_paged(self, address, length)
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for SpanningIovMem {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let mut mem = SpanningIovMem {
        buf: vec![b'A'; 4093],
    };
    let outcome = dispatcher
        .dispatch(
            &root,
            SyscallRequest::new(66, SyscallArgs::from([1, IOV_ADDR, 1, 0, 0, 0])),
            &mut mem,
            &CompatReporter::default(),
        )
        .unwrap();
    assert_eq!(outcome, DispatchOutcome::Returned { value: 4093 });
}

#[test]
fn writev_gather_and_per_iovec_propagate_read_suspended_from_prefix_fallback() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    const IOV_ADDR: u64 = 0x100000;
    const BUF_ADDR: u64 = 0x200003;
    const FULL_LEN: usize = 4093 + 64;

    struct FallbackSuspendMem {
        wait: PortalOwnerWait,
        prefix_suspended: Cell<bool>,
        resume_bytes: Vec<u8>,
    }
    impl carrick_guest_mem::GuestMemory for FallbackSuspendMem {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            if address == IOV_ADDR && length == 16 {
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&BUF_ADDR.to_ne_bytes());
                bytes.extend_from_slice(&(FULL_LEN as u64).to_ne_bytes());
                return Ok(bytes);
            }
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn read_bytes_prefix(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            assert_eq!((address, length), (BUF_ADDR, FULL_LEN));
            if !self.prefix_suspended.replace(true) {
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(77_u64),
                })));
            }
            Ok(self.resume_bytes.clone())
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            assert_eq!(continuation.take::<u64>(), Some(77));
            Ok(self.resume_bytes.clone())
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for FallbackSuspendMem {}

    let handle = unsafe {
        El1MmHandle::from_admitted_owner(
            NonZeroU64::new(1).unwrap(),
            ReservationMm::new(2).unwrap(),
            NonZeroU64::new(3).unwrap(),
        )
    };
    let wait = unsafe { PortalOwnerWait::from_owner(handle, PortalWaitCause::Editor, 9) };
    let mut expected = vec![b'A'; 4093];
    expected.extend(vec![b'B'; 64]);

    // 1. Bounded gather path (`fs.rs:429`): ReadSuspended from prefix fallback must
    //    suspend rather than drop the suspension and report EFAULT.
    let mem = FallbackSuspendMem {
        wait,
        prefix_suspended: Cell::new(false),
        resume_bytes: expected.clone(),
    };
    let iov = [LinuxIovec::new(BUF_ADDR, FULL_LEN as u64)];
    let gathered = super::gather_bounded_iovec_bytes_from(&mem, &iov, 0, Vec::new()).unwrap();
    let Some(super::GatheredIovecOutcome::Suspended {
        bytes,
        next_iovec,
        suspension,
    }) = gathered
    else {
        panic!("expected Suspended from gather_bounded_iovec_bytes_from");
    };
    assert!(bytes.is_empty());
    assert_eq!(next_iovec, 1);
    assert_eq!(mem.resume_read(suspension.continuation).unwrap(), expected);

    // 2. PerIovec path (`rw.rs:5551`): ReadSuspended from prefix fallback must
    //    suspend, and a resumed non-empty short prefix must write those bytes.
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let contents = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: "/out.bin".to_owned(),
            contents: Arc::clone(&contents),
            offset: 0,
            writable: true,
            max_size: 8192,
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install out.bin: {other:?}"),
    };
    let mut mem = FallbackSuspendMem {
        wait,
        prefix_suspended: Cell::new(false),
        resume_bytes: vec![b'A'; 4093],
    };
    let request = SyscallRequest::new(66, SyscallArgs::from([fd as u64, IOV_ADDR, 1, 0, 0, 0]));
    let reporter = CompatReporter::default();
    let outcome = dispatcher
        .dispatch(&root, request, &mut mem, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(pending) = outcome else {
        panic!("expected WriteCopyInSuspended, got {outcome:?}");
    };
    let resumed = dispatcher
        .resume_owned_write_copy_in(
            &root,
            request,
            pending,
            &mut mem,
            &reporter,
            None,
            crate::dispatch::OrdinaryDispatchRoute {
                host_wait: None,
                lease: None,
                mm_executor: None,
            },
        )
        .unwrap();
    assert_eq!(resumed, DispatchOutcome::Returned { value: 4093 });
    assert_eq!(contents.read().to_vec(), vec![b'A'; 4093]);
}

#[test]
fn owner_copyin_wait_retains_pwritev_and_partial_iov_progress_across_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    const IOV_ADDR: u64 = 0x100000;
    const BUF0_ADDR: u64 = 0x200000;
    const BUF1_ADDR: u64 = 0x201000;

    struct PwritevSuspendedRead {
        wait: PortalOwnerWait,
        buf0_reads: Cell<usize>,
        buf1_starts: Cell<usize>,
        buf1_resumes: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for PwritevSuspendedRead {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match (address, length) {
                (IOV_ADDR, 16) => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF0_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&5_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (addr, 16) if addr == IOV_ADDR + 16 => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF1_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&8_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (BUF0_ADDR, 5) => {
                    self.buf0_reads.set(self.buf0_reads.get() + 1);
                    Ok(b"head-".to_vec())
                }
                (BUF1_ADDR, 8) => {
                    self.buf1_starts.set(self.buf1_starts.get() + 1);
                    Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                        wait: MemoryReadWait::Owner(self.wait),
                        continuation: OwnedReadContinuation::new(b"ta".to_vec()),
                    })))
                }
                _ => Err(MemoryError::OutOfBounds { address, length }),
            }
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut prefix = continuation.take::<Vec<u8>>().expect("exact transfer");
            let resumed = self.buf1_resumes.get();
            self.buf1_resumes.set(resumed + 1);
            if resumed == 0 {
                assert_eq!(prefix, b"ta");
                prefix.extend_from_slice(b"il");
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(prefix),
                })));
            }
            assert_eq!(prefix, b"tail");
            prefix.extend_from_slice(b"-510");
            Ok(prefix)
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for PwritevSuspendedRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1511),
            None,
        )
        .unwrap();
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = PwritevSuspendedRead {
        wait,
        buf0_reads: Cell::new(0),
        buf1_starts: Cell::new(0),
        buf1_resumes: Cell::new(0),
    };
    let original = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        b"0123".to_vec(),
    )));
    let replacement = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let make_file = |path: &str, contents: Arc<parking_lot::RwLock<carrick_vfs::SparseBuffer>>| {
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: path.to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        }
    };
    let fd = match dispatcher.install_fd(make_file("/original", Arc::clone(&original)), 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install original: {other:?}"),
    };
    let replacement_fd =
        match dispatcher.install_fd(make_file("/replacement", Arc::clone(&replacement)), 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("install replacement: {other:?}"),
        };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::PWRITEV.raw(),
        SyscallArgs::from([fd as u64, IOV_ADDR, 2, 4, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(first) = first else {
        panic!("pwritev owner suspension on second iovec must suspend: {first:?}");
    };
    assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.buf0_reads.get(), 1);
    assert_eq!(memory.buf1_starts.get(), 1);
    assert_eq!(original.read().len(), 4);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let resume = |pending, memory: &mut PwritevSuspendedRead| {
        dispatcher
            .resume_owned_write_copy_in(
                &root,
                request,
                pending,
                memory,
                &reporter,
                None,
                crate::dispatch::OrdinaryDispatchRoute {
                    host_wait: None,
                    lease: None,
                    mm_executor: None,
                },
            )
            .unwrap()
    };
    let second = resume(first, &mut memory);
    let DispatchOutcome::WriteCopyInSuspended(second) = second else {
        panic!("second owner wait on pwritev must retain same operation: {second:?}");
    };
    let final_outcome = resume(second, &mut memory);
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 13 });
    assert_eq!(original.read().read_range(0, 17), b"0123head-tail-510");
    assert_eq!(replacement.read().len(), 0);
    assert_eq!(memory.buf0_reads.get(), 1);
    assert_eq!(memory.buf1_starts.get(), 1);
    assert_eq!(memory.buf1_resumes.get(), 2);
}

#[test]
fn pwritev_bad_pointer_still_returns_efault() {
    const IOV_ADDR: u64 = 0x100000;
    struct BadPwritevPayload;
    impl carrick_guest_mem::GuestMemory for BadPwritevPayload {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            if address == IOV_ADDR && length == 16 {
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(&0x200000_u64.to_ne_bytes());
                bytes.extend_from_slice(&8_u64.to_ne_bytes());
                return Ok(bytes);
            }
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BadPwritevPayload {}
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let contents = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: "/f".to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("install fd: {other:?}"),
    };
    assert_eq!(
        dispatcher
            .dispatch(
                &root,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::PWRITEV.raw(),
                    SyscallArgs::from([fd, IOV_ADDR, 1, 0, 0, 0]),
                ),
                &mut BadPwritevPayload,
                &CompatReporter::default(),
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
}

#[test]
fn owner_copyin_wait_retains_pwrite64_across_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    struct SuspendedPwrite64Read {
        wait: PortalOwnerWait,
        starts: Cell<usize>,
        resumes: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for SuspendedPwrite64Read {
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            self.starts.set(self.starts.get() + 1);
            Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                wait: MemoryReadWait::Owner(self.wait),
                continuation: OwnedReadContinuation::new(b"preem".to_vec()),
            })))
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut prefix = continuation.take::<Vec<u8>>().expect("exact transfer");
            let resumed = self.resumes.get();
            self.resumes.set(resumed + 1);
            if resumed == 0 {
                assert_eq!(prefix, b"preem");
                prefix.extend_from_slice(b"ption");
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(prefix),
                })));
            }
            assert_eq!(prefix, b"preemption");
            prefix.extend_from_slice(b"-510");
            Ok(prefix)
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for SuspendedPwrite64Read {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1512),
            None,
        )
        .unwrap();
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = SuspendedPwrite64Read {
        wait,
        starts: Cell::new(0),
        resumes: Cell::new(0),
    };
    let original = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        b"01234567".to_vec(),
    )));
    let replacement = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let make_file = |path: &str, contents: Arc<parking_lot::RwLock<carrick_vfs::SparseBuffer>>| {
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: path.to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        }
    };
    let fd = match dispatcher.install_fd(make_file("/original", Arc::clone(&original)), 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install original: {other:?}"),
    };
    let replacement_fd =
        match dispatcher.install_fd(make_file("/replacement", Arc::clone(&replacement)), 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("install replacement: {other:?}"),
        };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::PWRITE64.raw(),
        SyscallArgs::from([fd as u64, 0x200120, 14, 8, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(first) = first else {
        panic!("pwrite64 owner suspension must retain operation: {first:?}");
    };
    assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.starts.get(), 1);
    assert_eq!(original.read().len(), 8);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let resume = |pending, memory: &mut SuspendedPwrite64Read| {
        dispatcher
            .resume_owned_write_copy_in(
                &root,
                request,
                pending,
                memory,
                &reporter,
                None,
                crate::dispatch::OrdinaryDispatchRoute {
                    host_wait: None,
                    lease: None,
                    mm_executor: None,
                },
            )
            .unwrap()
    };
    let second = resume(first, &mut memory);
    let DispatchOutcome::WriteCopyInSuspended(second) = second else {
        panic!("second owner wait on pwrite64 must retain same operation: {second:?}");
    };
    let final_outcome = resume(second, &mut memory);
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 14 });
    assert_eq!(original.read().read_range(0, 22), b"01234567preemption-510");
    assert_eq!(replacement.read().len(), 0);
    assert_eq!(memory.starts.get(), 1);
    assert_eq!(memory.resumes.get(), 2);
}

#[test]
fn pwrite64_bad_pointer_still_returns_efault() {
    struct BadPointer;
    impl carrick_guest_mem::GuestMemory for BadPointer {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BadPointer {}
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let contents = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: "/f".to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("install fd: {other:?}"),
    };
    assert_eq!(
        dispatcher
            .dispatch(
                &root,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::PWRITE64.raw(),
                    SyscallArgs::from([fd, 0x200120, 14, 0, 0, 0]),
                ),
                &mut BadPointer,
                &CompatReporter::default(),
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
}

#[test]
fn owner_copyin_wait_retains_sendto_across_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    struct SuspendedSendtoRead {
        wait: PortalOwnerWait,
        starts: Cell<usize>,
        resumes: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for SuspendedSendtoRead {
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            self.starts.set(self.starts.get() + 1);
            Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                wait: MemoryReadWait::Owner(self.wait),
                continuation: OwnedReadContinuation::new(b"send".to_vec()),
            })))
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut prefix = continuation.take::<Vec<u8>>().expect("exact transfer");
            let resumed = self.resumes.get();
            self.resumes.set(resumed + 1);
            if resumed == 0 {
                assert_eq!(prefix, b"send");
                prefix.extend_from_slice(b"to");
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(prefix),
                })));
            }
            assert_eq!(prefix, b"sendto");
            prefix.extend_from_slice(b"-510");
            Ok(prefix)
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for SuspendedSendtoRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1513),
            None,
        )
        .unwrap();
    let (orig_writer, orig_reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let (repl_writer, repl_reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: Arc::clone(&orig_writer),
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install orig socket: {other:?}"),
    };
    let replacement_fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: Arc::clone(&repl_writer),
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install repl socket: {other:?}"),
    };
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = SuspendedSendtoRead {
        wait,
        starts: Cell::new(0),
        resumes: Cell::new(0),
    };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::SENDTO.raw(),
        SyscallArgs::from([fd as u64, 0x200120, 10, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(first) = first else {
        panic!("sendto owner suspension must retain operation: {first:?}");
    };
    assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let resume = |pending, memory: &mut SuspendedSendtoRead| {
        dispatcher
            .resume_owned_write_copy_in(
                &root,
                request,
                pending,
                memory,
                &reporter,
                None,
                crate::dispatch::OrdinaryDispatchRoute {
                    host_wait: None,
                    lease: None,
                    mm_executor: None,
                },
            )
            .unwrap()
    };
    let second = resume(first, &mut memory);
    let DispatchOutcome::WriteCopyInSuspended(second) = second else {
        panic!("second owner wait on sendto must retain same operation: {second:?}");
    };
    let final_outcome = resume(second, &mut memory);
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 10 });
    let mut recv_buf = [0_u8; 16];
    let (read_n, _) = orig_reader.recv_stream(&mut recv_buf, 0).unwrap();
    assert_eq!(&recv_buf[..read_n], b"sendto-510");
    assert_eq!(
        repl_reader.recv_stream(&mut recv_buf, 0).err(),
        Some(LINUX_EAGAIN)
    );
    assert_eq!(memory.starts.get(), 1);
    assert_eq!(memory.resumes.get(), 2);
}

#[test]
fn sendto_bad_pointer_still_returns_efault() {
    struct BadPointer;
    impl carrick_guest_mem::GuestMemory for BadPointer {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BadPointer {}
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let (writer, _reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: writer,
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("install socket: {other:?}"),
    };
    assert_eq!(
        dispatcher
            .dispatch(
                &root,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::SENDTO.raw(),
                    SyscallArgs::from([fd, 0x200120, 10, 0, 0, 0]),
                ),
                &mut BadPointer,
                &CompatReporter::default(),
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
}

#[test]
fn owner_copyin_wait_retains_sendmsg_and_partial_iov_progress_across_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    const MSG_ADDR: u64 = 0x090000;
    const IOV_ADDR: u64 = 0x100000;
    const BUF0_ADDR: u64 = 0x200000;
    const BUF1_ADDR: u64 = 0x201000;

    struct SendmsgSuspendedRead {
        wait: PortalOwnerWait,
        buf0_reads: Cell<usize>,
        buf1_starts: Cell<usize>,
        buf1_resumes: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for SendmsgSuspendedRead {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match (address, length) {
                (MSG_ADDR, 56) => {
                    let mut msg = [0_u8; 56];
                    msg[16..24].copy_from_slice(&IOV_ADDR.to_ne_bytes());
                    msg[24..32].copy_from_slice(&2_u64.to_ne_bytes());
                    Ok(msg.to_vec())
                }
                (IOV_ADDR, 16) => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF0_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&4_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (addr, 16) if addr == IOV_ADDR + 16 => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF1_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&7_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (BUF0_ADDR, 4) => {
                    self.buf0_reads.set(self.buf0_reads.get() + 1);
                    Ok(b"msg-".to_vec())
                }
                (BUF1_ADDR, 7) => {
                    self.buf1_starts.set(self.buf1_starts.get() + 1);
                    Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                        wait: MemoryReadWait::Owner(self.wait),
                        continuation: OwnedReadContinuation::new(b"pa".to_vec()),
                    })))
                }
                _ => Err(MemoryError::OutOfBounds { address, length }),
            }
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            let mut prefix = continuation.take::<Vec<u8>>().expect("exact transfer");
            let resumed = self.buf1_resumes.get();
            self.buf1_resumes.set(resumed + 1);
            if resumed == 0 {
                assert_eq!(prefix, b"pa");
                prefix.extend_from_slice(b"rt");
                return Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(prefix),
                })));
            }
            assert_eq!(prefix, b"part");
            prefix.extend_from_slice(b"510");
            Ok(prefix)
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for SendmsgSuspendedRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1514),
            None,
        )
        .unwrap();
    let (orig_writer, orig_reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let (repl_writer, repl_reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: Arc::clone(&orig_writer),
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install orig socket: {other:?}"),
    };
    let replacement_fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: Arc::clone(&repl_writer),
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install repl socket: {other:?}"),
    };
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = SendmsgSuspendedRead {
        wait,
        buf0_reads: Cell::new(0),
        buf1_starts: Cell::new(0),
        buf1_resumes: Cell::new(0),
    };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::SENDMSG.raw(),
        SyscallArgs::from([fd as u64, MSG_ADDR, 0, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(first) = first else {
        panic!("sendmsg owner suspension must retain operation: {first:?}");
    };
    assert_eq!(first.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.buf0_reads.get(), 1);
    assert_eq!(memory.buf1_starts.get(), 1);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let resume = |pending, memory: &mut SendmsgSuspendedRead| {
        dispatcher
            .resume_owned_write_copy_in(
                &root,
                request,
                pending,
                memory,
                &reporter,
                None,
                crate::dispatch::OrdinaryDispatchRoute {
                    host_wait: None,
                    lease: None,
                    mm_executor: None,
                },
            )
            .unwrap()
    };
    let second = resume(first, &mut memory);
    let DispatchOutcome::WriteCopyInSuspended(second) = second else {
        panic!("second owner wait on sendmsg must retain same operation: {second:?}");
    };
    let final_outcome = resume(second, &mut memory);
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 11 });
    let mut recv_buf = [0_u8; 16];
    let (read_n, _) = orig_reader.recv_stream(&mut recv_buf, 0).unwrap();
    assert_eq!(&recv_buf[..read_n], b"msg-part510");
    assert_eq!(
        repl_reader.recv_stream(&mut recv_buf, 0).err(),
        Some(LINUX_EAGAIN)
    );
    assert_eq!(memory.buf0_reads.get(), 1);
    assert_eq!(memory.buf1_starts.get(), 1);
    assert_eq!(memory.buf1_resumes.get(), 2);
}

#[test]
fn sendmsg_bad_pointer_still_returns_efault() {
    struct BadPointer;
    impl carrick_guest_mem::GuestMemory for BadPointer {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BadPointer {}
    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let (writer, _reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: writer,
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as u64,
        other => panic!("install socket: {other:?}"),
    };
    assert_eq!(
        dispatcher
            .dispatch(
                &root,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::SENDMSG.raw(),
                    SyscallArgs::from([fd, 0x090000, 0, 0, 0, 0]),
                ),
                &mut BadPointer,
                &CompatReporter::default(),
            )
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
}

#[test]
fn owner_copyin_write_post_resume_helpers_ignore_reused_fd() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::num::NonZeroU64;

    struct OneSuspendRead(PortalOwnerWait);
    impl carrick_guest_mem::GuestMemory for OneSuspendRead {
        fn read_bytes_raw(&self, _: u64, _: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                wait: MemoryReadWait::Owner(self.0),
                continuation: OwnedReadContinuation::new(b"x".to_vec()),
            })))
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            Ok(continuation.take::<Vec<u8>>().unwrap())
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for OneSuspendRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1515),
            None,
        )
        .unwrap();
    let (orig_writer, _orig_reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    let (repl_writer, _repl_reader) = crate::dispatch::net::unix_pure::PureSocketInner::pair(
        carrick_abi::LINUX_SOCK_STREAM,
        Default::default(),
        Default::default(),
    );
    // Fill orig_writer so the blocking write after resume parks on EAGAIN -> WaitOnFds.
    orig_writer
        .send_stream(&vec![b'f'; 256 * 1024], Vec::new())
        .unwrap();
    assert_eq!(orig_writer.send_stream(b"x", Vec::new()), Err(LINUX_EAGAIN));

    let fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: Arc::clone(&orig_writer),
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install orig socket: {other:?}"),
    };
    let orig_authority = dispatcher.captured_slot_authority(fd).unwrap();
    let replacement_fd = match dispatcher.install_fd(
        OpenDescription::InMemorySocket {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            socket: Arc::clone(&repl_writer),
        },
        0,
    ) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install repl socket: {other:?}"),
    };
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = OneSuspendRead(wait);
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::WRITE.raw(),
        SyscallArgs::from([fd as u64, 0x200120, 1, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(pending) = first else {
        panic!("write copy-in must suspend: {first:?}");
    };
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );
    let repl_authority = dispatcher.captured_slot_authority(fd).unwrap();
    assert_ne!(orig_authority, repl_authority);

    let outcome = dispatcher
        .resume_owned_write_copy_in(
            &root,
            request,
            pending,
            &mut memory,
            &reporter,
            None,
            crate::dispatch::OrdinaryDispatchRoute {
                host_wait: None,
                lease: None,
                mm_executor: None,
            },
        )
        .unwrap();
    let DispatchOutcome::WaitOnFds { fds, .. } = outcome else {
        panic!("blocking in-memory socket write must park on WaitOnFds: {outcome:?}");
    };
    assert_eq!(
        fds.logical_authorities_for_test(),
        vec![orig_authority],
        "resumed write wait must retain original slot authority rather than re-resolving reused fd"
    );
}

#[test]
fn owner_copyin_wait_retains_writev_across_iovec_array_suspension_and_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    const IOV_ADDR: u64 = 0x100000;
    const BUF0_ADDR: u64 = 0x200000;
    const BUF1_ADDR: u64 = 0x201000;

    struct WritevIovecArraySuspendedRead {
        wait: PortalOwnerWait,
        iov0_starts: Cell<usize>,
        iov0_resumes: Cell<usize>,
        iov1_reads: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for WritevIovecArraySuspendedRead {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match (address, length) {
                (IOV_ADDR, 16) => {
                    self.iov0_starts.set(self.iov0_starts.get() + 1);
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF0_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&6_u64.to_ne_bytes());
                    Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                        wait: MemoryReadWait::Owner(self.wait),
                        continuation: OwnedReadContinuation::new(bytes),
                    })))
                }
                (addr, 16) if addr == IOV_ADDR + 16 => {
                    self.iov1_reads.set(self.iov1_reads.get() + 1);
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF1_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&10_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (BUF0_ADDR, 6) => Ok(b"first-".to_vec()),
                (BUF1_ADDR, 10) => Ok(b"second-510".to_vec()),
                _ => Err(MemoryError::OutOfBounds { address, length }),
            }
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            self.iov0_resumes.set(self.iov0_resumes.get() + 1);
            Ok(continuation.take::<Vec<u8>>().expect("exact iovec entry"))
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for WritevIovecArraySuspendedRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1516),
            None,
        )
        .unwrap();
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = WritevIovecArraySuspendedRead {
        wait,
        iov0_starts: Cell::new(0),
        iov0_resumes: Cell::new(0),
        iov1_reads: Cell::new(0),
    };
    let original = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let replacement = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let make_file = |path: &str, contents: Arc<parking_lot::RwLock<carrick_vfs::SparseBuffer>>| {
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: path.to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        }
    };
    let fd = match dispatcher.install_fd(make_file("/original", Arc::clone(&original)), 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install original: {other:?}"),
    };
    let replacement_fd =
        match dispatcher.install_fd(make_file("/replacement", Arc::clone(&replacement)), 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("install replacement: {other:?}"),
        };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::WRITEV.raw(),
        SyscallArgs::from([fd as u64, IOV_ADDR, 2, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(pending) = first else {
        panic!("writev owner suspension on iovec array must suspend: {first:?}");
    };
    assert_eq!(pending.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.iov0_starts.get(), 1);
    assert_eq!(memory.iov1_reads.get(), 0);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let final_outcome = dispatcher
        .resume_owned_write_copy_in(
            &root,
            request,
            pending,
            &mut memory,
            &reporter,
            None,
            crate::dispatch::OrdinaryDispatchRoute {
                host_wait: None,
                lease: None,
                mm_executor: None,
            },
        )
        .unwrap();
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 16 });
    assert_eq!(original.read().read_range(0, 16), b"first-second-510");
    assert_eq!(replacement.read().len(), 0);
    assert_eq!(memory.iov0_starts.get(), 1);
    assert_eq!(memory.iov0_resumes.get(), 1);
    assert_eq!(memory.iov1_reads.get(), 1);
}

#[test]
fn owner_copyin_wait_retains_pwritev_across_iovec_array_suspension_and_fd_reuse() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    const IOV_ADDR: u64 = 0x100000;
    const BUF0_ADDR: u64 = 0x200000;
    const BUF1_ADDR: u64 = 0x201000;

    struct PwritevIovecArraySuspendedRead {
        wait: PortalOwnerWait,
        iov0_starts: Cell<usize>,
        iov0_resumes: Cell<usize>,
        iov1_reads: Cell<usize>,
    }
    impl carrick_guest_mem::GuestMemory for PwritevIovecArraySuspendedRead {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match (address, length) {
                (IOV_ADDR, 16) => {
                    self.iov0_starts.set(self.iov0_starts.get() + 1);
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF0_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&5_u64.to_ne_bytes());
                    Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                        wait: MemoryReadWait::Owner(self.wait),
                        continuation: OwnedReadContinuation::new(bytes),
                    })))
                }
                (addr, 16) if addr == IOV_ADDR + 16 => {
                    self.iov1_reads.set(self.iov1_reads.get() + 1);
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF1_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&8_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (BUF0_ADDR, 5) => Ok(b"head-".to_vec()),
                (BUF1_ADDR, 8) => Ok(b"tail-510".to_vec()),
                _ => Err(MemoryError::OutOfBounds { address, length }),
            }
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(&self, continuation: OwnedReadContinuation) -> Result<Vec<u8>, MemoryError> {
            self.iov0_resumes.set(self.iov0_resumes.get() + 1);
            Ok(continuation.take::<Vec<u8>>().expect("exact iovec entry"))
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for PwritevIovecArraySuspendedRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1517),
            None,
        )
        .unwrap();
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = PwritevIovecArraySuspendedRead {
        wait,
        iov0_starts: Cell::new(0),
        iov0_resumes: Cell::new(0),
        iov1_reads: Cell::new(0),
    };
    let original = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        b"0123".to_vec(),
    )));
    let replacement = Arc::new(parking_lot::RwLock::new(carrick_vfs::SparseBuffer::from(
        Vec::new(),
    )));
    let make_file = |path: &str, contents: Arc<parking_lot::RwLock<carrick_vfs::SparseBuffer>>| {
        OpenDescription::InMemoryFile {
            base: OpenDescriptionBase::new(LINUX_O_WRONLY),
            path: path.to_owned(),
            contents,
            offset: 0,
            writable: true,
            max_size: 100,
        }
    };
    let fd = match dispatcher.install_fd(make_file("/original", Arc::clone(&original)), 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install original: {other:?}"),
    };
    let replacement_fd =
        match dispatcher.install_fd(make_file("/replacement", Arc::clone(&replacement)), 0) {
            DispatchOutcome::Returned { value } => value as i32,
            other => panic!("install replacement: {other:?}"),
        };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::PWRITEV.raw(),
        SyscallArgs::from([fd as u64, IOV_ADDR, 2, 4, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(pending) = first else {
        panic!("pwritev owner suspension on iovec array must suspend: {first:?}");
    };
    assert_eq!(pending.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.iov0_starts.get(), 1);
    assert_eq!(memory.iov1_reads.get(), 0);
    assert_eq!(original.read().len(), 4);

    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::CLOSE.raw(),
                    SyscallArgs::from([fd as u64, 0, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                SyscallRequest::new(
                    carrick_abi::syscall::nr::DUP3.raw(),
                    SyscallArgs::from([replacement_fd as u64, fd as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd as i64 },
    );

    let final_outcome = dispatcher
        .resume_owned_write_copy_in(
            &root,
            request,
            pending,
            &mut memory,
            &reporter,
            None,
            crate::dispatch::OrdinaryDispatchRoute {
                host_wait: None,
                lease: None,
                mm_executor: None,
            },
        )
        .unwrap();
    assert_eq!(final_outcome, DispatchOutcome::Returned { value: 13 });
    assert_eq!(original.read().read_range(0, 17), b"0123head-tail-510");
    assert_eq!(replacement.read().len(), 0);
    assert_eq!(memory.iov0_starts.get(), 1);
    assert_eq!(memory.iov0_resumes.get(), 1);
    assert_eq!(memory.iov1_reads.get(), 1);
}

#[test]
fn owner_copyin_writev_bounded_gather_resume_fault_writes_readable_prefix() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use carrick_guest_mem::{MemoryReadSuspension, MemoryReadWait, OwnedReadContinuation};
    use std::num::NonZeroU64;

    const IOV_ADDR: u64 = 0x100000;
    const BUF0_ADDR: u64 = 0x200000;
    const BUF1_ADDR: u64 = 0x201000;

    struct BoundedGatherResumeFaultRead {
        wait: PortalOwnerWait,
    }
    impl carrick_guest_mem::GuestMemory for BoundedGatherResumeFaultRead {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            match (address, length) {
                (IOV_ADDR, 16) => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF0_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&6_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (addr, 16) if addr == IOV_ADDR + 16 => {
                    let mut bytes = Vec::with_capacity(16);
                    bytes.extend_from_slice(&BUF1_ADDR.to_ne_bytes());
                    bytes.extend_from_slice(&6_u64.to_ne_bytes());
                    Ok(bytes)
                }
                (BUF0_ADDR, 6) => Ok(b"prefix".to_vec()),
                (BUF1_ADDR, 6) => Err(MemoryError::ReadSuspended(Box::new(MemoryReadSuspension {
                    wait: MemoryReadWait::Owner(self.wait),
                    continuation: OwnedReadContinuation::new(Vec::<u8>::new()),
                }))),
                _ => Err(MemoryError::OutOfBounds { address, length }),
            }
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            unreachable!()
        }
        fn resume_read(
            &self,
            _continuation: OwnedReadContinuation,
        ) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds {
                address: BUF1_ADDR,
                length: 6,
            })
        }
    }
    impl carrick_guest_mem::CurrentMmMemory for BoundedGatherResumeFaultRead {}

    let mut dispatcher = SyscallDispatcher::new();
    let root = dispatcher.capture_one_task_context().unwrap();
    let wait = unsafe {
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = BoundedGatherResumeFaultRead { wait };
    let mut pipe_fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let read_end = HostFdRef::new(pipe_fds[0]);
    let write_desc = OpenDescription::HostPipe {
        base: OpenDescriptionBase::new(LINUX_O_WRONLY),
        host_fd: HostFdRef::new(pipe_fds[1]),
        is_read_end: false,
        pipe_id: 510,
        pty: None,
        bidirectional: false,
        write_kind: HostWriteKind::PipeLike,
        stdio_stream: None,
    };
    let fd = match dispatcher.install_fd(write_desc, 0) {
        DispatchOutcome::Returned { value } => value as i32,
        other => panic!("install host pipe write end: {other:?}"),
    };
    let request = SyscallRequest::new(
        carrick_abi::syscall::nr::WRITEV.raw(),
        SyscallArgs::from([fd as u64, IOV_ADDR, 2, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, request, &mut memory, &reporter)
        .unwrap();
    let DispatchOutcome::WriteCopyInSuspended(pending) = first else {
        panic!("bounded gather writev must suspend on second iovec: {first:?}");
    };
    let outcome = dispatcher
        .resume_owned_write_copy_in(
            &root,
            request,
            pending,
            &mut memory,
            &reporter,
            None,
            crate::dispatch::OrdinaryDispatchRoute {
                host_wait: None,
                lease: None,
                mm_executor: None,
            },
        )
        .unwrap();
    assert_eq!(
        outcome,
        DispatchOutcome::Returned { value: 6 },
        "fault on later iovec after resume must write readable prefix (writev07 shape)"
    );
    let mut read_buf = [0u8; 6];
    let n = unsafe { libc::read(read_end.raw(), read_buf.as_mut_ptr().cast(), read_buf.len()) };
    assert_eq!(n, 6);
    assert_eq!(&read_buf, b"prefix");
}

/// Real immutable lower directory and sparse production memory: a failed
/// directory copyout must not consume records before a subsequent untouched
/// private destination can receive them. No memory backend double is involved.
#[test]
fn getdents64_fault_preserves_cursor_for_untouched_private_destination() {
    use carrick_mem::elf::SegmentPerms;
    use carrick_mem::memory::{AddressSpace, AddressSpaceMetadata, MemoryRegionMetadata};
    const BASE: u64 = 0x400000;
    let lower = tempfile::tempdir().unwrap();
    std::fs::create_dir(lower.path().join("stdlib")).unwrap();
    for i in 0..400 {
        std::fs::write(lower.path().join(format!("stdlib/module_{i:04}.py")), b"").unwrap();
    }
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_rootfs_layer(RootFs::from_immutable_host_dir(lower.path()).unwrap());
    let mut memory = AddressSpace::from_metadata(AddressSpaceMetadata {
        entry: GuestVa::new(BASE),
        initial_stack_pointer: GuestVa::new(BASE),
        linux_auxv_image: Vec::new(),
        regions: vec![MemoryRegionMetadata {
            start: GuestVa::new(BASE),
            end: GuestVa::new(BASE + 0x20000),
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
        }],
        ro_spans: Vec::new(),
    })
    .unwrap();
    assert!(memory.regions()[0].shared_initialized_bytes().1.is_empty());
    memory.write_bytes(BASE, b"/stdlib\0").unwrap();
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut call = |number, args| match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(number, SyscallArgs(args)),
            &mut memory,
            &CompatReporter::default(),
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        DispatchOutcome::Errno { errno } => -i64::from(errno.get()),
        other => panic!("unexpected outcome: {other:?}"),
    };
    let fd = call(56, [LINUX_AT_FDCWD, BASE, LINUX_O_DIRECTORY, 0, 0, 0]);
    assert!(fd >= 0, "openat: {fd}");
    assert_eq!(call(61, [fd as u64, BASE + 0x10000, 1, 0, 0, 0]), -22);
    assert_eq!(call(61, [fd as u64, 0, 32768, 0, 0, 0]), -14);
    let copied = call(61, [fd as u64, BASE + 0x10000, 32768, 0, 0, 0]);
    assert!(copied > 4096, "fault consumed directory records: {copied}");
    assert_eq!(call(61, [fd as u64, BASE + 0x10000, 32768, 0, 0, 0]), 0);
    let bytes = memory.read_bytes(BASE + 0x10000, copied as usize).unwrap();
    let mut call = |number, args| match dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(number, SyscallArgs(args)),
            &mut memory,
            &CompatReporter::default(),
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        DispatchOutcome::Errno { errno } => -i64::from(errno.get()),
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(call(62, [fd as u64, 0, LINUX_SEEK_SET, 0, 0, 0]), 0);
    assert_eq!(
        call(61, [fd as u64, BASE + 0x20000 - 48, 32768, 0, 0, 0]),
        48,
        "two complete dot records survive the next-page fault"
    );
    assert_eq!(
        call(61, [fd as u64, BASE + 0x10000, 32768, 0, 0, 0]),
        16000,
        "retry starts at first uncommitted record"
    );
    assert_eq!(
        call(61, [fd as u64, 0, 32768, 0, 0, 0]),
        0,
        "EOF needs no buffer backing"
    );

    let mut names = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let len = u16::from_le_bytes(bytes[at + 16..at + 18].try_into().unwrap()) as usize;
        let name = &bytes[at + 19..at + len];
        let end = name.iter().position(|b| *b == 0).unwrap();
        names.push(std::str::from_utf8(&name[..end]).unwrap().to_owned());
        at += len;
    }
    assert_eq!(names.len(), 402);
    assert_eq!(&names[..2], &[".", ".."]);
    for i in 0..400 {
        assert!(names.contains(&format!("module_{i:04}.py")));
    }
}

#[test]
fn directory_record_batches_fit_production_owner_admission() {
    for count in [10, 100, 400, 4096] {
        let entries: Vec<_> = (0..count)
            .map(|i| RootFsDirEntry {
                name: match i % 3 {
                    0 => "x".into(),
                    1 => format!("module_{i:04}.py"),
                    _ => "x".repeat(255),
                },
                ino: 1,
                metadata: RootFsMetadata {
                    path: "/stdlib".into(),
                    kind: RootFsEntryKind::File,
                    mode: 0o644,
                    size: 0,
                },
            })
            .collect();
        let expected: usize = entries.iter().map(dirent64_record_len).sum();
        for address in [0x400000, 0x400064, 0x400ff0] {
            let mut offset = 0;
            let mut delivered = 0;
            let mut batches = 0;
            while offset < entries.len() {
                let (bytes, next) = super::directory::directory_record_batch(
                    &entries,
                    offset,
                    address + delivered,
                    32768,
                )
                .unwrap();
                let range = carrick_guest_mem::GuestWriteRange::new(
                    GuestVa::new(address + delivered),
                    bytes.len(),
                )
                .unwrap();
                assert!(
                    carrick_guest_mem::PreparedStreamRanges::new(&[range]).is_ok(),
                    "directory copy exceeds owner PREPARE: {} bytes",
                    bytes.len()
                );
                assert!(next > offset);
                batches += 1;
                delivered += bytes.len() as u64;
                offset = next;
            }
            assert_eq!(delivered, expected as u64);
            assert!(
                batches <= 2 * (expected.div_ceil(4096) + 1),
                "work must scale with pages, not individual entries: {batches}"
            );
        }
    }
}

/// A test-only preparation adapter injects an owner refusal over real sparse
/// AddressSpace. Production dispatch and resume must retain the selected file
/// across sibling fd reuse. This tests routing, not live owner enrollment or
/// runtime signal delivery (those require the signed binding).
#[test]
fn directory_retained_selection_survives_sibling_fd_reuse_and_releases_on_drop() {
    use carrick_guest_mem::{
        CurrentMmMemory, GuestWriteRange, MemoryPrepareError, MemoryReadWait, PreparedGuestWrite,
        PreparedStreamRanges, UserMemoryVenue,
    };
    use carrick_mem::elf::SegmentPerms;
    use carrick_mem::memory::{AddressSpace, AddressSpaceMetadata, MemoryRegionMetadata};
    struct PreparationAdapter {
        inner: AddressSpace,
        refusal: Option<MemoryPrepareError>,
        commits: usize,
        released_physical: Option<std::sync::Weak<ReadyPhysical>>,
    }
    #[derive(Debug)]
    struct ReadyPhysical;
    impl carrick_guest_mem::PhysicalMemoryWait for ReadyPhysical {
        fn is_ready(&self) -> bool {
            true
        }
        fn enroll(
            &self,
            _: Arc<dyn Fn() + Send + Sync>,
        ) -> (Box<dyn std::fmt::Debug + Send + Sync>, bool) {
            (Box::new(()), true)
        }
    }
    struct Prepared<'a> {
        memory: &'a mut PreparationAdapter,
        range: GuestWriteRange,
    }
    impl PreparedGuestWrite for Prepared<'_> {
        fn commit(self: Box<Self>, outputs: &[&[u8]]) {
            assert_eq!(outputs.len(), 1);
            assert_eq!(outputs[0].len(), self.range.len());
            self.memory
                .inner
                .write_bytes(self.range.address().raw(), outputs[0])
                .unwrap();
            self.memory.commits += 1;
        }
    }
    impl GuestMemory for PreparationAdapter {
        fn user_memory_venue(&self) -> UserMemoryVenue {
            UserMemoryVenue::Owner
        }
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            self.inner.read_bytes(address, length)
        }
        fn write_bytes_raw(&mut self, _: u64, _: &[u8]) -> Result<(), MemoryError> {
            panic!("owner directory copy must use prepared commit");
        }
        fn prepare_write(
            &mut self,
            ranges: &[GuestWriteRange],
        ) -> Result<Box<dyn PreparedGuestWrite + '_>, MemoryPrepareError> {
            PreparedStreamRanges::new(ranges).unwrap();
            assert_eq!(ranges.len(), 1);
            if let Some(error) = self.refusal.take() {
                return Err(error);
            }
            if let Some(physical) = &self.released_physical {
                assert_eq!(
                    physical.strong_count(),
                    1,
                    "ready physical exclusion must be dropped before re-preparation"
                );
            }
            Ok(Box::new(Prepared {
                memory: self,
                range: ranges[0],
            }))
        }
    }
    impl CurrentMmMemory for PreparationAdapter {}
    const BASE: u64 = 0x400000;
    let lower = tempfile::tempdir().unwrap();
    for (dir, name) in [
        ("original", "original.py"),
        ("replacement", "replacement.py"),
    ] {
        std::fs::create_dir(lower.path().join(dir)).unwrap();
        std::fs::write(lower.path().join(dir).join(name), b"").unwrap();
    }
    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_rootfs_layer(RootFs::from_immutable_host_dir(lower.path()).unwrap());
    let root = dispatcher.capture_one_task_context().unwrap();
    let lease = crate::dispatch::copyout_tests::running_lease(&root);
    let identity = lease.task_state_authority().unwrap();
    let sibling = root
        .kernel()
        .clone_thread(
            &root,
            crate::kernel::ClonePlan::from_flags(
                carrick_abi::LinuxCloneFlags::THREAD
                    | carrick_abi::LinuxCloneFlags::SIGHAND
                    | carrick_abi::LinuxCloneFlags::VM
                    | carrick_abi::LinuxCloneFlags::FILES,
            )
            .unwrap(),
            carrick_hal::ThreadId::synthetic_for_tests(1759),
            None,
        )
        .unwrap();
    assert_ne!(root.thread().key(), sibling.thread().key());
    let mut memory = AddressSpace::from_metadata(AddressSpaceMetadata {
        entry: GuestVa::new(BASE),
        initial_stack_pointer: GuestVa::new(BASE),
        linux_auxv_image: Vec::new(),
        regions: vec![MemoryRegionMetadata {
            start: GuestVa::new(BASE),
            end: GuestVa::new(BASE + 0x20000),
            perms: SegmentPerms {
                read: true,
                write: true,
                execute: false,
            },
            shared: false,
        }],
        ro_spans: Vec::new(),
    })
    .unwrap();
    memory.write_bytes(BASE, b"/original\0").unwrap();
    memory.write_bytes(BASE + 32, b"/replacement\0").unwrap();
    // SAFETY: synthetic receipt used only by this adapter and dispatch routing;
    // never offered to a live owner or the runtime's authenticated wait queue.
    let wait = unsafe {
        use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
        use std::num::NonZeroU64;
        PortalOwnerWait::from_owner(
            El1MmHandle::from_admitted_owner(
                NonZeroU64::new(1).unwrap(),
                ReservationMm::new(root.shared().mm().id().raw()).unwrap(),
                NonZeroU64::new(3).unwrap(),
            ),
            PortalWaitCause::Reservations,
            7,
        )
    };
    let mut memory = PreparationAdapter {
        inner: memory,
        refusal: None,
        commits: 0,
        released_physical: None,
    };
    let reporter = CompatReporter::default();
    let request = |nr, args| SyscallRequest::new(nr, SyscallArgs(args));
    let fd = match dispatcher
        .dispatch(
            &root,
            request(56, [LINUX_AT_FDCWD, BASE, LINUX_O_DIRECTORY, 0, 0, 0]),
            &mut memory,
            &reporter,
        )
        .unwrap()
    {
        DispatchOutcome::Returned { value } => value,
        other => panic!("open original: {other:?}"),
    };
    let target = dispatcher.open_file(fd as i32).unwrap();
    let description = Arc::clone(&target.description);
    let read = request(61, [fd as u64, BASE + 0x10000, 32768, 0, 0, 0]);
    memory.refusal = Some(MemoryPrepareError::OwnerWait(wait));
    let DispatchOutcome::OutputSuspended(pending) = dispatcher
        .dispatch_with_lease(&root, read, &mut memory, &reporter, Some(&lease))
        .unwrap()
    else {
        panic!("transient owner refusal must suspend");
    };
    assert_eq!(pending.wait(), &MemoryReadWait::Owner(wait));
    assert_eq!(memory.commits, 0);
    assert!(matches!(
        &*crate::kernel::FileDescription::read_for_io(&description).unwrap(),
        OpenDescription::Directory { offset: 0, .. }
    ));
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                request(57, [fd as u64, 0, 0, 0, 0, 0]),
                &mut memory,
                &reporter
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 }
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &sibling,
                request(56, [LINUX_AT_FDCWD, BASE + 32, LINUX_O_DIRECTORY, 0, 0, 0]),
                &mut memory,
                &reporter
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd }
    );
    assert_eq!(description.fd_ref_count(), 1);
    let result = pending
        .resume(&root, &mut memory, identity, &dispatcher.fs_view())
        .unwrap();
    assert_eq!(memory.commits, 1);
    let DispatchOutcome::Returned { value } = result else {
        panic!("retained read: {result:?}");
    };
    let bytes = memory
        .inner
        .read_bytes(BASE + 0x10000, value as usize)
        .unwrap();
    assert!(
        bytes
            .windows(b"original.py\0".len())
            .any(|s| s == b"original.py\0")
    );
    assert!(
        !bytes
            .windows(b"replacement.py\0".len())
            .any(|s| s == b"replacement.py\0")
    );
    assert_eq!(
        description.fd_ref_count(),
        0,
        "completion releases last functional reference"
    );
    let replacement = dispatcher.open_file(fd as i32).unwrap();
    // Internal preparation failures cannot be disguised as invalid addresses.
    memory.refusal = Some(MemoryPrepareError::Fault(MemoryError::HostMap(
        "internal refusal".into(),
    )));
    assert!(matches!(
        dispatcher.dispatch_with_lease(&root, read, &mut memory, &reporter, Some(&lease)),
        Err(DispatchError::MemoryPreparation(_))
    ));
    memory.refusal = Some(MemoryPrepareError::Fault(MemoryError::OutOfBounds {
        address: BASE + 0x10000,
        length: 32,
    }));
    assert_eq!(
        dispatcher
            .dispatch_with_lease(&root, read, &mut memory, &reporter, Some(&lease))
            .unwrap(),
        DispatchOutcome::errno(LINUX_EFAULT)
    );
    memory.refusal = Some(MemoryPrepareError::OwnerWait(wait));
    let DispatchOutcome::OutputSuspended(pending) = dispatcher
        .dispatch_with_lease(&root, read, &mut memory, &reporter, Some(&lease))
        .unwrap()
    else {
        panic!("cancellation must own the pending read");
    };
    assert!(matches!(
        &*crate::kernel::FileDescription::read_for_io(&replacement.description).unwrap(),
        OpenDescription::Directory { offset: 0, .. }
    ));
    dispatcher
        .dispatch(
            &sibling,
            request(57, [fd as u64, 0, 0, 0, 0, 0]),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(replacement.description.fd_ref_count(), 1);
    drop(pending);
    assert_eq!(
        replacement.description.fd_ref_count(),
        0,
        "cancellation releases the exact last functional reference"
    );
    // Physical readiness is a dependency notification, not a prepared permit.
    // Its writer exclusion must be released before re-preparing the buffer.
    dispatcher
        .dispatch(
            &root,
            request(56, [LINUX_AT_FDCWD, BASE + 32, LINUX_O_DIRECTORY, 0, 0, 0]),
            &mut memory,
            &reporter,
        )
        .unwrap();
    let physical = Arc::new(ReadyPhysical);
    memory.released_physical = Some(Arc::downgrade(&physical));
    memory.refusal = Some(MemoryPrepareError::Physical(
        carrick_guest_mem::OwnedMemoryWait(physical.clone()),
    ));
    let DispatchOutcome::OutputSuspended(pending) = dispatcher
        .dispatch_with_lease(&root, read, &mut memory, &reporter, Some(&lease))
        .unwrap()
    else {
        panic!("physical preparation must retain the directory");
    };
    assert_eq!(Arc::strong_count(&physical), 2);
    let result = pending
        .resume(&root, &mut memory, identity, &dispatcher.fs_view())
        .unwrap();
    assert!(matches!(result, DispatchOutcome::Returned { value } if value > 0));
    assert_eq!(Arc::strong_count(&physical), 1);
    root.thread().yield_from_executor(lease).unwrap();
}

#[test]
fn fs_queries_and_signalfd_wait_for_owner_refused_copyout_without_consuming_state() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    use carrick_abi::syscall::nr;

    const BASE: u64 = 0x4000_0000;
    const FILL: u8 = 0xa5;
    const PATH: u64 = BASE + 0x40;
    const NAME: u64 = BASE + 0x80;
    const VAL: u64 = BASE + 0xc0;
    const OUT: u64 = BASE + 0x100;
    const OUT2: u64 = BASE + 0x300;

    let target_tmp = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    let lower = tempfile::tempdir_in(&target_tmp).unwrap_or_else(|_| tempfile::tempdir().unwrap());
    std::fs::write(lower.path().join("item"), b"hello").unwrap();
    let mut dispatcher = SyscallDispatcher::new();
    let backend = carrick_vfs::fs_backend::HostFsBackend::from_path(lower.path()).unwrap();
    dispatcher.set_fs_backend(Box::new(backend));
    dispatcher.set_rootfs_layer(RootFs::from_immutable_host_dir(lower.path()).unwrap());
    let context = dispatcher.capture_one_task_context().unwrap();
    let reporter = CompatReporter::default();
    let mut memory = OwnerRefusingMemory::new(BASE, 0x2000, FILL);

    // 1. read_signalfd in fs.rs must return OwnerMemoryWait without consuming
    // the pending signal, and deliver the exact signal on the retry.
    dispatcher.mark_process_signal_pending(&context, crate::linux_abi::LINUX_SIGUSR1);
    let mask = carrick_abi::SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGUSR1);
    let tid = crate::thread::ThreadId::from_wire_key(context.thread().key().tid.raw() as i32);
    memory.seed(OUT, &[FILL; 128]);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT, 128, mask, tid),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert_eq!(memory.read_bytes(OUT, 128).unwrap(), vec![FILL; 128]);
    assert!(
        context
            .shared()
            .pending_signals()
            .present()
            .contains(crate::linux_abi::LINUX_SIGUSR1),
        "refused signalfd copyout must leave pending signal intact",
    );
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT, 128, mask, tid),
        DispatchOutcome::Returned { value: 128 },
    );
    let signo = u32::from_le_bytes(memory.read_bytes(OUT, 4).unwrap().try_into().unwrap());
    assert_eq!(signo, crate::linux_abi::LINUX_SIGUSR1 as u32);

    // 2. getcwd (mount.rs) and getxattr / listxattr (xattr.rs -> fs.rs::copyout_bytes).
    memory.seed(OUT, &[FILL; 16]);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(nr::GETCWD.raw(), SyscallArgs::from([OUT, 16, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert_eq!(memory.read_bytes(OUT, 2).unwrap(), vec![FILL; 2]);
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(nr::GETCWD.raw(), SyscallArgs::from([OUT, 16, 0, 0, 0, 0])),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 2 },
    );
    assert_eq!(memory.read_bytes(OUT, 2).unwrap(), b"/\0");

    memory.seed(PATH, b"/item\0");
    memory.seed(NAME, b"user.tag\0");
    memory.seed(VAL, b"v1");
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::SETXATTR.raw(),
                    SyscallArgs::from([PATH, NAME, VAL, 2, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    memory.seed(OUT, &[FILL; 16]);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::GETXATTR.raw(),
                    SyscallArgs::from([PATH, NAME, OUT, 16, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert_eq!(memory.read_bytes(OUT, 2).unwrap(), vec![FILL; 2]);
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::GETXATTR.raw(),
                    SyscallArgs::from([PATH, NAME, OUT, 16, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 2 },
    );
    assert_eq!(memory.read_bytes(OUT, 2).unwrap(), b"v1");

    memory.seed(OUT2, &[FILL; 16]);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::LISTXATTR.raw(),
                    SyscallArgs::from([PATH, OUT2, 16, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert_eq!(memory.read_bytes(OUT2, 9).unwrap(), vec![FILL; 9]);
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::LISTXATTR.raw(),
                    SyscallArgs::from([PATH, OUT2, 16, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 9 },
    );
    assert_eq!(memory.read_bytes(OUT2, 9).unwrap(), b"user.tag\0");
}

#[test]
fn fcntl_getlk_and_getown_ex_wait_for_owner_refused_copyout_without_mutating_locks() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    use carrick_abi::syscall::nr;
    use std::os::fd::IntoRawFd;

    const BASE: u64 = 0x4000_0000;
    const FILL: u8 = 0xa5;
    const FLOCK_ADDR: u64 = BASE + 0x100;
    const OUT_ADDR: u64 = BASE + 0x200;

    let mut dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let reporter = CompatReporter::default();
    let mut memory = OwnerRefusingMemory::new(BASE, 0x2000, FILL);

    let host_fd = tempfile::tempfile().unwrap().into_raw_fd();
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::fstat(host_fd, &mut st) }, 0);
    let file_id = LeaseFileId::Inode {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
    };
    let DispatchOutcome::Returned { value: fd } = dispatcher.install_fd(
        OpenDescription::HostFile {
            base: OpenDescriptionBase::new(LINUX_O_RDWR),
            host_fd: HostFdRef::new(host_fd),
            metadata: RootFsMetadata {
                path: "/host-lock-target".into(),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 64,
            },
            writable: true,
        },
        0,
    ) else {
        panic!("install host file fd");
    };

    let seed_wrlck_probe = |memory: &mut OwnerRefusingMemory| {
        let mut flock = [0u8; 32];
        flock[0..2].copy_from_slice(&(LINUX_F_WRLCK as i16).to_le_bytes());
        flock[2..4].copy_from_slice(&(libc::SEEK_SET as i16).to_le_bytes());
        flock[8..16].copy_from_slice(&0i64.to_le_bytes());
        flock[16..24].copy_from_slice(&16i64.to_le_bytes());
        flock[24..28].copy_from_slice(&777i32.to_le_bytes());
        memory.seed(FLOCK_ADDR, &flock);
    };

    // 1. Uncontended F_GETLK (writes 2-byte F_UNLCK): refused copyout must
    // wait without overwriting l_type, then write F_UNLCK on retry.
    seed_wrlck_probe(&mut memory);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::FCNTL.raw(),
                    SyscallArgs::from([fd as u64, LINUX_F_GETLK, FLOCK_ADDR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert_eq!(
        i16::from_le_bytes(
            memory
                .read_bytes(FLOCK_ADDR, 2)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        LINUX_F_WRLCK as i16,
        "uncontended F_GETLK must not overwrite l_type before retry",
    );
    assert!(dispatcher.fs_view().fs.classic_record_locks.is_empty());
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::FCNTL.raw(),
                    SyscallArgs::from([fd as u64, LINUX_F_GETLK, FLOCK_ADDR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(
        i16::from_le_bytes(
            memory
                .read_bytes(FLOCK_ADDR, 2)
                .unwrap()
                .try_into()
                .unwrap()
        ),
        LINUX_F_UNLCK as i16,
    );

    // 2. Contended F_GETLK and F_OFD_GETLK (writes 32-byte conflicting flock):
    // refused copyout must wait without mutating the lock table or caller buffer.
    let blocker = LogicalRecordLockRequest {
        file: file_id,
        owner: LogicalRecordLockOwner::Process { pid: 99, serial: 9 },
        range: LogicalRecordLockRange { start: 4, end: 12 },
        write: true,
    };
    assert_eq!(
        dispatcher
            .fs_view()
            .fs
            .classic_record_locks
            .try_set(blocker),
        Ok(()),
    );
    for cmd in [LINUX_F_GETLK, LINUX_F_OFD_GETLK] {
        seed_wrlck_probe(&mut memory);
        let wait = memory.refuse_next();
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::FCNTL.raw(),
                        SyscallArgs::from([fd as u64, cmd, FLOCK_ADDR, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
        );
        assert_eq!(
            i64::from_le_bytes(
                memory
                    .read_bytes(FLOCK_ADDR + 8, 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            0,
            "refused conflict copyout must leave caller flock untouched",
        );
        assert_eq!(
            dispatcher
                .fs_view()
                .fs
                .classic_record_locks
                .state()
                .locks
                .len(),
            1,
        );
        assert_eq!(
            dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(
                        nr::FCNTL.raw(),
                        SyscallArgs::from([fd as u64, cmd, FLOCK_ADDR, 0, 0, 0]),
                    ),
                    &mut memory,
                    &reporter,
                )
                .unwrap(),
            DispatchOutcome::Returned { value: 0 },
        );
        assert_eq!(
            i64::from_le_bytes(
                memory
                    .read_bytes(FLOCK_ADDR + 8, 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            ),
            4,
        );
        if cmd == LINUX_F_OFD_GETLK {
            assert_eq!(
                i32::from_le_bytes(
                    memory
                        .read_bytes(FLOCK_ADDR + 24, 4)
                        .unwrap()
                        .try_into()
                        .unwrap(),
                ),
                -1,
            );
        }
    }

    // 3. F_GETOWN_EX: refused copyout must wait without overwriting caller buffer.
    memory.seed(OUT_ADDR, &[FILL; 8]);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::FCNTL.raw(),
                    SyscallArgs::from([fd as u64, LINUX_F_GETOWN_EX, OUT_ADDR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert_eq!(memory.read_bytes(OUT_ADDR, 8).unwrap(), vec![FILL; 8]);
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::FCNTL.raw(),
                    SyscallArgs::from([fd as u64, LINUX_F_GETOWN_EX, OUT_ADDR, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    assert_eq!(memory.read_bytes(OUT_ADDR, 8).unwrap(), [0u8; 8]);
}

#[test]
fn xattr_partial_copyout_resumes_after_owner_wait_when_output_overlaps_name_or_fd_is_replaced() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;
    use carrick_abi::syscall::nr;
    use carrick_guest_mem::{
        CurrentMmMemory, GuestMemory, GuestWriteRange, MemoryError, MemoryPrepareError,
        PreparedGuestWrite, UserMemoryVenue,
    };
    struct NthPrepareRefusingMemory {
        inner: OwnerRefusingMemory,
        refuse_on_prepare: Option<usize>,
    }

    impl NthPrepareRefusingMemory {
        fn new(base: u64, len: usize, fill: u8) -> Self {
            Self {
                inner: OwnerRefusingMemory::new(base, len, fill),
                refuse_on_prepare: None,
            }
        }

        fn refuse_prepare_at(&mut self, call_index: usize) {
            self.refuse_on_prepare = Some(call_index);
        }

        fn seed(&mut self, address: u64, bytes: &[u8]) {
            self.inner.seed(address, bytes);
        }
    }

    impl GuestMemory for NthPrepareRefusingMemory {
        fn user_memory_venue(&self) -> UserMemoryVenue {
            UserMemoryVenue::Owner
        }

        fn prepare_write(
            &mut self,
            ranges: &[GuestWriteRange],
        ) -> Result<Box<dyn PreparedGuestWrite + '_>, MemoryPrepareError> {
            if self.refuse_on_prepare == Some(self.inner.prepares) {
                self.refuse_on_prepare = None;
                let _ = self.inner.refuse_next();
            }
            self.inner.prepare_write(ranges)
        }

        fn guest_range_is_writable(
            &self,
            address: u64,
            length: usize,
        ) -> Result<bool, carrick_el1_abi::PortalOwnerWait> {
            self.inner.guest_range_is_writable(address, length)
        }

        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            self.inner.read_bytes_raw(address, length)
        }

        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            self.inner.write_bytes_raw(address, bytes)
        }
    }

    impl CurrentMmMemory for NthPrepareRefusingMemory {}

    use carrick_vfs::fs_backend::{
        BackendError, FsBackend, HostFdOpen, MemoryBackend, OverlayEntry, OverlayEntryKind,
        OverlayRenameOutcome,
    };
    use carrick_vfs::rootfs::{RootFsEntryKind, RootFsMetadata};

    #[derive(Default)]
    struct XattrTestBackend {
        inner: MemoryBackend,
        xattrs: parking_lot::Mutex<std::collections::BTreeMap<(String, String), Vec<u8>>>,
    }

    impl FsBackend for XattrTestBackend {
        fn lookup(&self, path: &str) -> Option<OverlayEntry> {
            self.inner.lookup(path)
        }
        fn lookup_kind(&self, path: &str) -> Option<OverlayEntryKind> {
            self.inner.lookup_kind(path)
        }
        fn metadata(&self, path: &str) -> Option<RootFsMetadata> {
            self.inner.metadata(path)
        }
        fn file_contents(&self, path: &str) -> Option<Vec<u8>> {
            self.inner.file_contents(path)
        }
        fn make_dir(&self, path: &str) -> Result<(), BackendError> {
            self.inner.make_dir(path)
        }
        fn create_file(&self, path: &str) -> Result<(), BackendError> {
            self.inner.create_file(path)
        }
        fn set_file_contents(&self, path: &str, contents: Vec<u8>) -> Result<(), BackendError> {
            self.inner.set_file_contents(path, contents)
        }
        fn remove_entry(&self, path: &str) -> bool {
            self.inner.remove_entry(path)
        }
        fn mark_deleted(&self, path: &str) -> Result<(), BackendError> {
            self.inner.mark_deleted(path)
        }
        fn child_names(&self, dir: &str) -> Vec<(String, RootFsEntryKind, Option<u64>)> {
            self.inner.child_names(dir)
        }
        fn deleted_child_names(&self, dir: &str) -> Vec<String> {
            self.inner.deleted_child_names(dir)
        }
        fn rename_overlay_entry(
            &self,
            from: &str,
            to: &str,
        ) -> Result<OverlayRenameOutcome, BackendError> {
            self.inner.rename_overlay_entry(from, to)
        }
        fn open_raw_fd(
            &self,
            path: &str,
            write: bool,
            create: bool,
            trunc: bool,
        ) -> HostFdOpen<i32> {
            self.inner.open_raw_fd(path, write, create, trunc)
        }
        fn set_xattr(
            &self,
            path: &str,
            name: &str,
            value: &[u8],
            _flags: i32,
            _follow: bool,
        ) -> Result<(), crate::linux_abi::LinuxErrno> {
            self.xattrs
                .lock()
                .insert((path.to_owned(), name.to_owned()), value.to_vec());
            Ok(())
        }
        fn get_xattr(
            &self,
            path: &str,
            name: &str,
            _follow: bool,
        ) -> Result<Vec<u8>, crate::linux_abi::LinuxErrno> {
            self.xattrs
                .lock()
                .get(&(path.to_owned(), name.to_owned()))
                .cloned()
                .ok_or(carrick_abi::LINUX_ENODATA)
        }
    }

    const BASE: u64 = 0x4000_0000;
    const FILL: u8 = 0xa5;
    const PATH_A: u64 = BASE + 0x20;
    const PATH_B: u64 = BASE + 0x40;
    const NAME: u64 = BASE + 0x80;
    const VAL_IN: u64 = BASE + 0x100;
    const OUT_BUF: u64 = BASE + 0x2000;

    let backend = XattrTestBackend::default();
    backend.set_file_contents("/file_a", b"a".to_vec()).unwrap();
    backend.set_file_contents("/file_b", b"b".to_vec()).unwrap();

    let mut dispatcher = SyscallDispatcher::new();
    dispatcher.set_fs_backend(Box::new(backend));
    let context = dispatcher.capture_one_task_context().unwrap();
    let reporter = CompatReporter::default();
    let mut memory = NthPrepareRefusingMemory::new(BASE, 0x8000, FILL);

    let big_a: Vec<u8> = (0..5000).map(|i| b'A' + (i % 26) as u8).collect();
    let big_b: Vec<u8> = (0..5000).map(|i| b'a' + (i % 26) as u8).collect();
    memory.seed(PATH_A, b"/file_a\0");
    memory.seed(PATH_B, b"/file_b\0");
    memory.seed(NAME, b"user.big\0");
    memory.seed(VAL_IN, &big_a);
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::SETXATTR.raw(),
                    SyscallArgs::from([PATH_A, NAME, VAL_IN, 5000, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );
    memory.seed(VAL_IN, &big_b);
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::SETXATTR.raw(),
                    SyscallArgs::from([PATH_B, NAME, VAL_IN, 5000, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: 0 },
    );

    // 1. Overlapping output/input-name case: place the input name inside the
    // first 4096 bytes of OUT_BUF, refuse the 2nd chunk prepare (at offset 4096),
    // and verify redispatch finishes and returns 5000 instead of ENAMETOOLONG (36).
    let overlap_name = OUT_BUF + 16;
    memory.seed(OUT_BUF, &[FILL; 5000]);
    memory.seed(overlap_name, b"user.big\0");
    let second_prepare = memory.inner.prepares + 1;
    memory.refuse_prepare_at(second_prepare);
    let first = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                nr::GETXATTR.raw(),
                SyscallArgs::from([PATH_A, overlap_name, OUT_BUF, 5000, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert!(
        matches!(first, DispatchOutcome::OwnerMemoryWait { .. }),
        "expected OwnerMemoryWait on second chunk prepare, got {first:?}",
    );
    let resumed = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                nr::GETXATTR.raw(),
                SyscallArgs::from([PATH_A, overlap_name, OUT_BUF, 5000, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(resumed, DispatchOutcome::Returned { value: 5000 });
    assert_eq!(memory.read_bytes(OUT_BUF, 5000).unwrap(), big_a);

    // 2. Replacing the fd during suspension must not change which file is read:
    // open file_a on fd_a and file_b on fd_b, start fgetxattr(fd_a, ..., 5000),
    // refuse the 2nd chunk prepare after 4096 bytes from file_a are written,
    // dup3(fd_b, fd_a, 0) during the suspension, and verify redispatch completes
    // with file_a's 5000 bytes.
    let DispatchOutcome::Returned { value: fd_a } = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                nr::OPENAT.raw(),
                SyscallArgs::from([LINUX_AT_FDCWD, PATH_A, LINUX_O_RDONLY, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    else {
        panic!("expected file_a openat to succeed");
    };
    let DispatchOutcome::Returned { value: fd_b } = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                nr::OPENAT.raw(),
                SyscallArgs::from([LINUX_AT_FDCWD, PATH_B, LINUX_O_RDONLY, 0, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap()
    else {
        panic!("expected file_b openat to succeed");
    };

    memory.seed(OUT_BUF, &[FILL; 5000]);
    let second_prepare = memory.inner.prepares + 1;
    memory.refuse_prepare_at(second_prepare);
    let first_fd = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                nr::FGETXATTR.raw(),
                SyscallArgs::from([fd_a as u64, NAME, OUT_BUF, 5000, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert!(
        matches!(first_fd, DispatchOutcome::OwnerMemoryWait { .. }),
        "expected OwnerMemoryWait on fgetxattr second chunk prepare, got {first_fd:?}",
    );
    assert_eq!(
        dispatcher
            .dispatch(
                &context,
                SyscallRequest::new(
                    nr::DUP3.raw(),
                    SyscallArgs::from([fd_b as u64, fd_a as u64, 0, 0, 0, 0]),
                ),
                &mut memory,
                &reporter,
            )
            .unwrap(),
        DispatchOutcome::Returned { value: fd_a },
    );
    let resumed_fd = dispatcher
        .dispatch(
            &context,
            SyscallRequest::new(
                nr::FGETXATTR.raw(),
                SyscallArgs::from([fd_a as u64, NAME, OUT_BUF, 5000, 0, 0]),
            ),
            &mut memory,
            &reporter,
        )
        .unwrap();
    assert_eq!(resumed_fd, DispatchOutcome::Returned { value: 5000 });
    assert_eq!(memory.read_bytes(OUT_BUF, 5000).unwrap(), big_a);
}

#[test]
fn signalfd_read_bounds_permit_secures_available_records_and_consumes_on_genuine_fault() {
    use crate::dispatch::copyout::owner_fixture::OwnerRefusingMemory;

    const BASE: u64 = 0x4000_0000;
    const FILL: u8 = 0xa5;
    const OUT: u64 = BASE + 0x100;

    let dispatcher = SyscallDispatcher::new();
    let context = dispatcher.capture_one_task_context().unwrap();
    let tid = crate::thread::ThreadId::from_wire_key(context.thread().key().tid.raw() as i32);
    let mask = carrick_abi::SigSet::EMPTY.with(crate::linux_abi::LINUX_SIGUSR1);
    let mut memory = OwnerRefusingMemory::new(BASE, 0x4000, FILL);

    // Defect 2: one pending signal with an 8192-byte buffer must return 128
    // without exceeding the 4096-byte single-permit limit.
    dispatcher.mark_process_signal_pending(&context, crate::linux_abi::LINUX_SIGUSR1);
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT, 8192, mask, tid),
        DispatchOutcome::Returned { value: 128 },
    );
    let signo = u32::from_le_bytes(memory.read_bytes(OUT, 4).unwrap().try_into().unwrap());
    assert_eq!(signo, crate::linux_abi::LINUX_SIGUSR1 as u32);

    // Defect 4: one pending signal with count 256 where only the first 128 bytes
    // are writable must return 128 instead of EFAULT.
    memory.protect_readonly(OUT + 128, 128);
    dispatcher.mark_process_signal_pending(&context, crate::linux_abi::LINUX_SIGUSR1);
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT, 256, mask, tid),
        DispatchOutcome::Returned { value: 128 },
    );

    // Defect 5: a transient owner refusal preserves the pending signal, whereas
    // a genuine fault (writing to read-only or unmapped memory) consumes the
    // faulting signal so the next nonblocking read returns EAGAIN (11).
    dispatcher.mark_process_signal_pending(&context, crate::linux_abi::LINUX_SIGUSR1);
    let wait = memory.refuse_next();
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT + 128, 128, mask, tid),
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
    );
    assert!(
        context
            .shared()
            .pending_signals()
            .present()
            .contains(crate::linux_abi::LINUX_SIGUSR1),
        "transient owner refusal must preserve the pending signal",
    );
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT + 128, 128, mask, tid),
        DispatchOutcome::errno(LINUX_EFAULT),
    );
    assert_eq!(
        dispatcher
            .fs_view()
            .read_signalfd(&context, &mut memory, OUT, 128, mask, tid),
        DispatchOutcome::errno(LINUX_EAGAIN),
        "genuine fault on signalfd read must consume the faulting signal",
    );
}

/// #1338 A1 / #2975: a guest syscall that would shrink a file a shared file
/// window maps is refused by the host size door on the object it would
/// mutate. Each case reaches that object by a route a path check beside the
/// mutation could misjudge. The window is recorded by pinning the file's
/// host inode, as `HostFileOp::MapShared` does.
mod window_size_door {
    use super::*;
    use carrick_vfs::fs_backend::HostFsBackend;

    const SYS_OPENAT: u64 = 56;
    const SYS_TRUNCATE: u64 = 45;
    const SYS_FTRUNCATE: u64 = 46;
    const AT_FDCWD: u64 = LINUX_AT_FDCWD as i64 as u64;
    const PATH: u64 = crate::memory::LINUX_IDENTITY_PAGE_BASE + 256;

    struct Run {
        dispatcher: SyscallDispatcher,
        memory: LinearMemory,
        scratch: tempfile::TempDir,
    }

    impl Run {
        /// `--fs host`: rootfs files are host inodes, as a window's are.
        fn new() -> Self {
            let scratch = tempfile::tempdir().unwrap();
            let mut dispatcher = SyscallDispatcher::new();
            dispatcher.set_fs_backend(Box::new(HostFsBackend::from_path(scratch.path()).unwrap()));
            let base = crate::memory::LINUX_IDENTITY_PAGE_BASE;
            Self {
                dispatcher,
                memory: LinearMemory::new(base, vec![0; 4096]),
                scratch,
            }
        }

        fn rootfs_file(&self, path: &str, len: usize) -> std::path::PathBuf {
            let host = self.scratch.path().join(path.trim_start_matches('/'));
            std::fs::create_dir_all(host.parent().unwrap()).unwrap();
            self.dispatcher
                .fs
                .rootfs_vfs
                .set_file_contents(path, vec![0x42; len])
                .unwrap();
            self.scratch.path().join(path.trim_start_matches('/'))
        }

        fn call(&mut self, number: u64, path: Option<&str>, args: [u64; 6]) -> DispatchOutcome {
            if let Some(path) = path {
                let mut bytes = path.as_bytes().to_vec();
                bytes.push(0);
                self.memory.write_bytes_raw(PATH, &bytes).unwrap();
            }
            let context = self.dispatcher.capture_one_task_context().unwrap();
            self.dispatcher
                .dispatch(
                    &context,
                    SyscallRequest::new(number, SyscallArgs::from(args)),
                    &mut self.memory,
                    &CompatReporter::default(),
                )
                .unwrap()
        }

        fn open(&mut self, path: &str, flags: u64) -> DispatchOutcome {
            self.call(SYS_OPENAT, Some(path), [AT_FDCWD, PATH, flags, 0, 0, 0])
        }
    }

    /// Record `host` as windowed; the returned pair keeps both the inode and fence pin live.
    fn window(
        _run: &Run,
        host: &std::path::Path,
    ) -> (std::fs::File, carrick_vfs::host_size::WindowRegistration) {
        let pin = std::fs::File::open(host).unwrap();
        let reg = carrick_vfs::host_size::record(std::os::fd::AsFd::as_fd(&pin)).unwrap();
        (pin, reg)
    }

    fn size(host: &std::path::Path) -> u64 {
        std::fs::metadata(host).unwrap().len()
    }

    /// `open("/proc/self/fd/N", O_TRUNC)` of a windowed host file. The
    /// reopen goes by the description's path, with a copy of the
    /// description as the fallback for an unlinked file. Red before: the
    /// fallback was prepared first, and preparing it truncated the host
    /// file through the descriptor, before the by-path open was fenced.
    #[test]
    fn proc_fd_reopen_truncation_of_a_windowed_file_changes_nothing() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let windowed = run.rootfs_file("/windowed", 8192);
        let plain = run.rootfs_file("/plain", 8192);
        let _pin = window(&run, &windowed);
        let mut fds = Vec::new();
        for path in ["/windowed", "/plain"] {
            let DispatchOutcome::Returned { value } = run.open(path, LINUX_O_RDWR) else {
                panic!("open {path}");
            };
            // The route under test: a host-backed description.
            let file = run.dispatcher.open_file(value as i32).unwrap();
            assert!(matches!(
                &*crate::kernel::FileDescription::read_for_io(&file.description).unwrap(),
                OpenDescription::HostFile { .. }
            ));
            fds.push(value);
        }
        assert_eq!(
            run.open(
                &format!("/proc/self/fd/{}", fds[0]),
                LINUX_O_RDWR | LINUX_O_TRUNC
            ),
            DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
        );
        assert_eq!(size(&windowed), 8192, "the windowed file keeps its bytes");
        assert_eq!(std::fs::read(&windowed).unwrap(), vec![0x42; 8192]);
        // A file no window maps is truncated by the same reopen.
        assert!(matches!(
            run.open(
                &format!("/proc/self/fd/{}", fds[1]),
                LINUX_O_RDWR | LINUX_O_TRUNC
            ),
            DispatchOutcome::Returned { .. }
        ));
        assert_eq!(size(&plain), 0);
    }

    /// A mount over a rootfs name whose rootfs file is windowed. Path
    /// `truncate(2)` goes to the mount that claims the path, as `open`
    /// does (#3000): the mounted file is truncated and the shadowed,
    /// windowed rootfs file is never touched. Red before: the truncate went
    /// to the shadowed rootfs file and the door answered ENOSYS.
    #[test]
    fn a_mount_over_a_windowed_rootfs_file_never_shrinks_it() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let shadowed = run.rootfs_file("/mnt/x", 8192);
        let _pin = window(&run, &shadowed);
        let mounted = tempfile::tempdir().unwrap();
        std::fs::write(mounted.path().join("x"), vec![0x17; 4096]).unwrap();
        run.dispatcher.register_mount(
            "/mnt",
            Box::new(carrick_vfs::BindVfs::new("/mnt", mounted.path(), false)),
        );
        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/mnt/x"), [PATH, 1024, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 },
            "truncate(2) through a writable bind mount"
        );
        assert_eq!(size(&mounted.path().join("x")), 1024, "the mounted file");
        assert_eq!(size(&shadowed), 8192, "the shadowed, windowed rootfs file");
        assert_eq!(std::fs::read(&shadowed).unwrap(), vec![0x42; 8192]);
    }

    /// #3000: path `truncate(2)` of a name only a mount has (no rootfs
    /// file) truncates the mount's file; a read-only mount answers EROFS.
    /// Red before: both answered EROFS (the rootfs had no such object).
    #[test]
    fn path_truncate_reaches_the_mount_that_claims_the_path() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let writable = tempfile::tempdir().unwrap();
        let readonly = tempfile::tempdir().unwrap();
        std::fs::write(writable.path().join("f"), vec![1; 4096]).unwrap();
        std::fs::write(readonly.path().join("f"), vec![2; 4096]).unwrap();
        run.dispatcher.register_mount(
            "/rw",
            Box::new(carrick_vfs::BindVfs::new("/rw", writable.path(), false)),
        );
        run.dispatcher.register_mount(
            "/ro",
            Box::new(carrick_vfs::BindVfs::new("/ro", readonly.path(), true)),
        );
        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/rw/f"), [PATH, 100, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(size(&writable.path().join("f")), 100);
        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/ro/f"), [PATH, 100, 0, 0, 0, 0]),
            DispatchOutcome::errno(LINUX_EROFS)
        );
        assert_eq!(size(&readonly.path().join("f")), 4096);
    }

    /// Early review P0 3 (#2975): a materialized description's resize
    /// takes the host size door's admission before it changes anything.
    /// Its writeback rewrites the windowed rootfs file, so the door
    /// refuses it on the object the rewrite opens, and the copy, its
    /// offset and its metadata are untouched: ENOSYS and no partial state.
    #[test]
    fn a_fenced_materialized_resize_changes_nothing() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let windowed = run.rootfs_file("/m", 8192);
        let _pin = window(&run, &windowed);
        let desc = OpenDescription::File {
            path: "/m".to_string(),
            contents: FileContents::dense(vec![0x42; 8192]),
            offset: 6000,
            writable: true,
            metadata: RootFsMetadata {
                path: std::path::PathBuf::from("/m"),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 8192,
            },
            base: OpenDescriptionBase::new(0),
        };
        let DispatchOutcome::Returned { value: fd } = run.dispatcher.install_fd(desc, 0) else {
            panic!("install_fd");
        };
        for (number, args) in [
            (SYS_FTRUNCATE, [fd as u64, 4096, 0, 0, 0, 0]),
            // fallocate(fd, 0, 0, 16384): a grow, rewritten by path.
            (47, [fd as u64, 0, 0, 16384, 0, 0]),
        ] {
            assert_eq!(
                run.call(number, None, args),
                DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS),
                "syscall {number}"
            );
            let file = run.dispatcher.open_file(fd as i32).unwrap();
            let open = crate::kernel::FileDescription::read_for_io(&file.description).unwrap();
            let OpenDescription::File {
                contents,
                offset,
                metadata,
                ..
            } = &*open
            else {
                panic!("a materialized description");
            };
            assert_eq!(contents.len().unwrap(), 8192, "syscall {number}: the copy");
            assert_eq!(*offset, 6000, "syscall {number}: the offset");
            assert_eq!(metadata.size, 8192, "syscall {number}: the metadata");
        }
        assert_eq!(std::fs::read(&windowed).unwrap(), vec![0x42; 8192]);
    }

    /// Review P0 3 on 5a4211a5b (#2975): the object a materialized resize's
    /// rewrite opens is not the one a check of its path beside it named.
    /// The rootfs's cached lookup of `/m` still names the plain file it
    /// created, but the host name now holds a windowed file (replaced on
    /// the host, behind the cache). The rewrite opens the windowed file, so
    /// the door must refuse it on that object, and the guest must see the
    /// refusal with nothing changed. Red before: the path pre-check
    /// admitted on the cached plain inode, the rewrite was refused, and the
    /// discarded refusal left `ftruncate` answering 0 with the copy
    /// shrunk.
    #[test]
    fn a_materialized_resize_whose_name_now_holds_a_windowed_file_changes_nothing() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let plain = run.rootfs_file("/m", 8192);
        let cached = run.dispatcher.fs.rootfs_vfs.path_inode_identity("/m");
        assert!(cached.is_some(), "the rootfs caches /m's plain inode");
        let windowed = run.scratch.path().join("w");
        std::fs::write(&windowed, vec![0x17; 8192]).unwrap();
        let _pin = window(&run, &windowed);
        std::fs::rename(&windowed, &plain).unwrap();
        // The setup's premise: the rootfs still names the replaced inode.
        assert_eq!(
            run.dispatcher.fs.rootfs_vfs.path_inode_identity("/m"),
            cached,
            "the cached lookup is stale"
        );
        let desc = OpenDescription::File {
            path: "/m".to_string(),
            contents: FileContents::dense(vec![0x42; 8192]),
            offset: 6000,
            writable: true,
            metadata: RootFsMetadata {
                path: std::path::PathBuf::from("/m"),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 8192,
            },
            base: OpenDescriptionBase::new(0),
        };
        let DispatchOutcome::Returned { value: fd } = run.dispatcher.install_fd(desc, 0) else {
            panic!("install_fd");
        };
        for (number, args) in [
            (SYS_FTRUNCATE, [fd as u64, 4096, 0, 0, 0, 0]),
            // fallocate(fd, 0, 0, 16384): a grow, rewritten by path.
            (47, [fd as u64, 0, 0, 16384, 0, 0]),
        ] {
            assert_eq!(
                run.call(number, None, args),
                DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS),
                "syscall {number}"
            );
            let file = run.dispatcher.open_file(fd as i32).unwrap();
            let open = crate::kernel::FileDescription::read_for_io(&file.description).unwrap();
            let OpenDescription::File {
                contents,
                offset,
                metadata,
                ..
            } = &*open
            else {
                panic!("a materialized description");
            };
            assert_eq!(contents.len().unwrap(), 8192, "syscall {number}: the copy");
            assert_eq!(*offset, 6000, "syscall {number}: the offset");
            assert_eq!(metadata.size, 8192, "syscall {number}: the metadata");
        }
        assert_eq!(
            std::fs::read(&plain).unwrap(),
            vec![0x17; 8192],
            "the windowed file now at /m keeps its bytes"
        );
    }

    /// Review P0 5 (#2975): bind-mount path `truncate(2)` checks path existence,
    /// directory/non-regular object type, and read-only mount before `RLIMIT_FSIZE`,
    /// and never blocks opening a bind-mounted FIFO without a peer.
    #[test]
    fn bind_mount_truncate_fifo_never_blocks_and_checks_path_before_rlimit_fsize() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let rw = tempfile::tempdir().unwrap();
        let ro = tempfile::tempdir().unwrap();
        std::fs::write(rw.path().join("reg"), vec![1; 4096]).unwrap();
        std::fs::create_dir(rw.path().join("dir")).unwrap();
        std::fs::write(ro.path().join("file"), vec![2; 4096]).unwrap();
        let fifo_path = rw.path().join("fifo");
        let cfifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o644) }, 0);

        run.dispatcher.register_mount(
            "/rw",
            Box::new(carrick_vfs::BindVfs::new("/rw", rw.path(), false)),
        );
        run.dispatcher.register_mount(
            "/ro",
            Box::new(carrick_vfs::BindVfs::new("/ro", ro.path(), true)),
        );

        // Non-blocking FIFO rejection even with length == 0 and no reader.
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let fifo_res = std::thread::scope(|scope| {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let dispatcher = &run.dispatcher;
            let ctx = &ctx;
            scope.spawn(move || {
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                mem.write_bytes_raw(PATH, b"/rw/fifo\0").unwrap();
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                let res = dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(SYS_TRUNCATE, SyscallArgs::from([PATH, 0, 0, 0, 0, 0])),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap();
                let _ = tx.send(res);
            });
            match rx.recv_timeout(std::time::Duration::from_secs(2)) {
                Ok(res) => res,
                Err(_) => {
                    // Unblock a hung O_WRONLY FIFO open before failing.
                    let _rd =
                        unsafe { libc::open(cfifo.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
                    panic!("truncate on bind-mounted FIFO blocked");
                }
            }
        });
        assert_eq!(fifo_res, DispatchOutcome::errno(LINUX_EINVAL));

        // Set soft RLIMIT_FSIZE = 100 and check error precedence above 100.
        let rlim_addr = crate::memory::LINUX_IDENTITY_PAGE_BASE + 512;
        run.memory
            .write_bytes_raw(
                rlim_addr,
                &[100_u64.to_le_bytes(), 4096_u64.to_le_bytes()].concat(),
            )
            .unwrap();
        assert_eq!(
            run.call(
                261,
                None,
                [0, carrick_abi::LINUX_RLIMIT_FSIZE, rlim_addr, 0, 0, 0],
            ),
            DispatchOutcome::Returned { value: 0 }
        );
        for (path, expected) in [
            ("/rw/absent", LINUX_ENOENT),
            ("/rw/dir", LINUX_EISDIR),
            ("/rw/fifo", LINUX_EINVAL),
            ("/ro/absent", LINUX_ENOENT),
            ("/ro/file", LINUX_EROFS),
            ("/rw/reg", LINUX_EFBIG),
        ] {
            assert_eq!(
                run.call(SYS_TRUNCATE, Some(path), [PATH, 1024, 0, 0, 0, 0]),
                DispatchOutcome::errno(expected),
                "truncate({path}, 1024) above RLIMIT_FSIZE"
            );
        }
    }

    /// Review P0 6 (#2975): concurrent materialized ftruncate/fallocate on the
    /// same open description must serialize rewrite and copy resize so host
    /// path size, copy length, and metadata size never diverge.
    #[test]
    fn concurrent_materialized_resize_keeps_path_and_description_consistent() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let run = Run::new();
        let plain = run.rootfs_file("/m", 8192);
        let desc = OpenDescription::File {
            path: "/m".to_string(),
            contents: FileContents::dense(vec![0x42; 8192]),
            offset: 0,
            writable: true,
            metadata: RootFsMetadata {
                path: std::path::PathBuf::from("/m"),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 8192,
            },
            base: OpenDescriptionBase::new(0),
        };
        let DispatchOutcome::Returned { value: fd } = run.dispatcher.install_fd(desc, 0) else {
            panic!("install_fd");
        };
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let dispatcher = &run.dispatcher;
        for round in 0..200 {
            let barrier = std::sync::Barrier::new(2);
            let (r1, r2) = std::thread::scope(|scope| {
                let h1 = scope.spawn(|| {
                    let mut mem =
                        LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                    let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                    let reg = crate::thread::ThreadRegistry::new(tid);
                    let futex = crate::thread::FutexTable::new();
                    barrier.wait();
                    dispatcher
                        .dispatch_threaded(
                            &ctx,
                            SyscallRequest::new(
                                SYS_FTRUNCATE,
                                SyscallArgs::from([fd as u64, 4096, 0, 0, 0, 0]),
                            ),
                            &mut mem,
                            &CompatReporter::default(),
                            crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                        )
                        .unwrap()
                });
                let mut mem2 =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                let tid2 = crate::thread::ThreadId::from_guest_supplied_tid(2);
                let reg2 = crate::thread::ThreadRegistry::new(tid2);
                let futex2 = crate::thread::FutexTable::new();
                barrier.wait();
                let (nr, args) = if round % 2 == 0 {
                    (SYS_FTRUNCATE, [fd as u64, 12288, 0, 0, 0, 0])
                } else {
                    (47, [fd as u64, 0, 0, 16384, 0, 0])
                };
                let r2 = dispatcher
                    .dispatch_threaded(
                        &ctx,
                        SyscallRequest::new(nr, SyscallArgs::from(args)),
                        &mut mem2,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid2, &reg2, &futex2),
                    )
                    .unwrap();
                (h1.join().unwrap(), r2)
            });
            assert_eq!(r1, DispatchOutcome::Returned { value: 0 });
            assert_eq!(r2, DispatchOutcome::Returned { value: 0 });

            let host_len = size(&plain);
            let file = dispatcher.open_file(fd as i32).unwrap();
            let open = crate::kernel::FileDescription::read_for_io(&file.description).unwrap();
            let OpenDescription::File {
                contents, metadata, ..
            } = &*open
            else {
                panic!("materialized");
            };
            let copy_len = contents.len().unwrap();
            assert_eq!(
                host_len, copy_len,
                "round {round}: host path len {host_len} != copy len {copy_len}"
            );
            assert_eq!(
                metadata.size as u64, copy_len,
                "round {round}: metadata size {} != copy len {copy_len}",
                metadata.size
            );
        }
    }

    #[test]
    fn interleaved_materialized_resize_never_splits_path_and_copy() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let run = Run::new();
        let plain = run.rootfs_file("/m", 8192);
        let desc = OpenDescription::File {
            path: "/m".to_string(),
            contents: FileContents::dense(vec![0x42; 8192]),
            offset: 0,
            writable: true,
            metadata: RootFsMetadata {
                path: std::path::PathBuf::from("/m"),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 8192,
            },
            base: OpenDescriptionBase::new(0),
        };
        let DispatchOutcome::Returned { value: fd } = run.dispatcher.install_fd(desc, 0) else {
            panic!("install_fd");
        };
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let ctx = &ctx;
        let dispatcher = &run.dispatcher;
        for (a_req, b_req) in [
            (
                SyscallRequest::new(
                    SYS_FTRUNCATE,
                    SyscallArgs::from([fd as u64, 4096, 0, 0, 0, 0]),
                ),
                SyscallRequest::new(
                    SYS_FTRUNCATE,
                    SyscallArgs::from([fd as u64, 12288, 0, 0, 0, 0]),
                ),
            ),
            (
                SyscallRequest::new(47, SyscallArgs::from([fd as u64, 0, 0, 16384, 0, 0])),
                SyscallRequest::new(
                    SYS_FTRUNCATE,
                    SyscallArgs::from([fd as u64, 4096, 0, 0, 0, 0]),
                ),
            ),
        ] {
            struct SendOnDrop(Option<std::sync::mpsc::SyncSender<()>>);
            impl Drop for SendOnDrop {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.try_send(());
                    }
                }
            }
            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (proceed_tx, proceed_rx) = std::sync::mpsc::sync_channel(1);
            let (b_before_tx, b_before_rx) = std::sync::mpsc::sync_channel(1);
            let (b_after_tx, b_after_rx) = std::sync::mpsc::sync_channel(1);
            std::thread::scope(|scope| {
                let mut proceed_guard = SendOnDrop(Some(proceed_tx));
                let ha = scope.spawn(move || {
                    super::test_materialized_resize_hook::install(entered_tx, proceed_rx);
                    let mut mem =
                        LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                    let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                    let reg = crate::thread::ThreadRegistry::new(tid);
                    let futex = crate::thread::FutexTable::new();
                    dispatcher
                        .dispatch_threaded(
                            ctx,
                            a_req,
                            &mut mem,
                            &CompatReporter::default(),
                            crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                        )
                        .unwrap()
                });
                entered_rx.recv().unwrap();
                let locked_desc = dispatcher.open_file(fd as i32).unwrap();
                assert!(
                    locked_desc
                        .description
                        .common()
                        .is_materialized_resize_locked(),
                    "thread A must hold materialized_resize across rewrite and apply"
                );
                let hb = scope.spawn(move || {
                    super::test_materialized_resize_hook::install_lock_signals(
                        b_before_tx,
                        b_after_tx,
                    );
                    let mut mem =
                        LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                    let tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
                    let reg = crate::thread::ThreadRegistry::new(tid);
                    let futex = crate::thread::FutexTable::new();
                    dispatcher
                        .dispatch_threaded(
                            ctx,
                            b_req,
                            &mut mem,
                            &CompatReporter::default(),
                            crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                        )
                        .unwrap()
                });
                b_before_rx.recv().unwrap();
                assert!(
                    locked_desc
                        .description
                        .common()
                        .is_materialized_resize_locked(),
                    "materialized_resize lock must remain held while thread A is paused"
                );
                assert!(
                    b_after_rx.try_recv().is_err(),
                    "thread B must not acquire materialized_resize before thread A releases it"
                );
                let _ = proceed_guard.0.take().unwrap().send(());
                b_after_rx.recv().unwrap();
                let ra = ha.join().unwrap();
                let rb = hb.join().unwrap();
                assert_eq!(ra, DispatchOutcome::Returned { value: 0 });
                assert_eq!(rb, DispatchOutcome::Returned { value: 0 });
                let host_len = size(&plain);
                let file = dispatcher.open_file(fd as i32).unwrap();
                let open = crate::kernel::FileDescription::read_for_io(&file.description).unwrap();
                let OpenDescription::File {
                    contents, metadata, ..
                } = &*open
                else {
                    panic!("materialized");
                };
                let copy_len = contents.len().unwrap();
                assert_eq!(host_len, copy_len, "host path len != copy len");
                assert_eq!(metadata.size as u64, copy_len);
            });
        }
    }

    #[test]
    fn interleaved_pwrite_and_growth_ftruncate_never_shrinks_windowed_file() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let backing = run.rootfs_file("/win", 4096);
        let _pin = window(&run, &backing);
        let fd1 = match run.open("/win", LINUX_O_RDWR) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open fd1: {other:?}"),
        };
        let fd2 = match run.open("/win", LINUX_O_RDWR) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open fd2: {other:?}"),
        };

        struct SendOnDrop(Option<std::sync::mpsc::SyncSender<()>>);
        impl Drop for SendOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.try_send(());
                }
            }
        }
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (proceed_tx, proceed_rx) = std::sync::mpsc::sync_channel(1);
        let (b_before_tx, b_before_rx) = std::sync::mpsc::sync_channel(1);
        let (b_after_tx, b_after_rx) = std::sync::mpsc::sync_channel(1);
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let ctx = &ctx;
        let dispatcher = &run.dispatcher;
        std::thread::scope(|scope| {
            let mut proceed_guard = SendOnDrop(Some(proceed_tx));
            let ha = scope.spawn(move || {
                carrick_vfs::host_size::test_resize_hook::install(entered_tx, proceed_rx);
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(
                            SYS_FTRUNCATE,
                            SyscallArgs::from([fd1, 8192, 0, 0, 0, 0]),
                        ),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap()
            });
            entered_rx.recv().unwrap();
            let hb = scope.spawn(move || {
                carrick_vfs::host_size::test_resize_hook::install_write_lock_signals(
                    b_before_tx,
                    b_after_tx,
                );
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 8192]);
                let buf_va = crate::memory::LINUX_IDENTITY_PAGE_BASE;
                mem.write_bytes_raw(buf_va, &[0x41u8; 4096]).unwrap();
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::PWRITE64.raw(),
                            SyscallArgs::from([fd2, buf_va, 4096, 8192, 0, 0]),
                        ),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap()
            });
            b_before_rx.recv().unwrap();
            assert!(
                carrick_vfs::host_size::test_resize_hook::window_write_lock_held(),
                "windowed admit_resize must hold WINDOWED write lock across ftruncate"
            );
            assert!(
                b_after_rx.try_recv().is_err(),
                "a pwrite through the door must not acquire WINDOWED read lock behind windowed resize (#2975 P0 1)"
            );
            let _ = proceed_guard.0.take().unwrap().send(());
            b_after_rx.recv().unwrap();
            let ra = ha.join().unwrap();
            let rb = hb.join().unwrap();
            assert_eq!(ra, DispatchOutcome::Returned { value: 0 });
            assert_eq!(rb, DispatchOutcome::Returned { value: 4096 });
            assert_eq!(
                size(&backing),
                12288,
                "concurrent pwrite must never turn an admitted growth ftruncate into a 12288->8192 shrink"
            );
        });
    }

    /// Codex r30 P0 1 (#2975): a whole-file `HostFsBackend::set_file_contents`
    /// rewrite on an empty windowed file releases its truncate guard before
    /// `write_all`; a concurrent `ftruncate` growth must wait behind the
    /// in-flight write rather than sampling EOF=0 and later shrinking 12 KiB
    /// back down to 8 KiB.
    #[test]
    fn set_file_contents_never_extends_during_admitted_resize() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let backing = run.rootfs_file("/win", 0);
        let _pin = window(&run, &backing);
        let fd1 = match run.open("/win", LINUX_O_RDWR) {
            DispatchOutcome::Returned { value } => value as u64,
            other => panic!("open fd1: {other:?}"),
        };

        struct SendOnDrop(Option<std::sync::mpsc::SyncSender<()>>);
        impl Drop for SendOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.try_send(());
                }
            }
        }
        let (b_entered_tx, b_entered_rx) = std::sync::mpsc::sync_channel(1);
        let (b_proceed_tx, b_proceed_rx) = std::sync::mpsc::sync_channel(1);
        let (a_entered_tx, a_entered_rx) = std::sync::mpsc::sync_channel(1);
        let (a_proceed_tx, a_proceed_rx) = std::sync::mpsc::sync_channel(1);
        let (a_before_tx, a_before_rx) = std::sync::mpsc::sync_channel(1);
        let (a_after_tx, a_after_rx) = std::sync::mpsc::sync_channel(1);
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let ctx = &ctx;
        let dispatcher = &run.dispatcher;
        std::thread::scope(|scope| {
            let mut b_proceed_guard = SendOnDrop(Some(b_proceed_tx));
            let mut a_proceed_guard = SendOnDrop(Some(a_proceed_tx));
            let hb = scope.spawn(move || {
                carrick_vfs::host_size::test_resize_hook::install_write(b_entered_tx, b_proceed_rx);
                dispatcher
                    .fs
                    .rootfs_vfs
                    .set_file_contents("/win", vec![0x43; 12288])
                    .unwrap();
            });
            b_entered_rx.recv().unwrap();
            let ha = scope.spawn(move || {
                carrick_vfs::host_size::test_resize_hook::install_resize_lock_signals(
                    a_before_tx,
                    a_after_tx,
                );
                carrick_vfs::host_size::test_resize_hook::install(a_entered_tx, a_proceed_rx);
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(
                            SYS_FTRUNCATE,
                            SyscallArgs::from([fd1, 8192, 0, 0, 0, 0]),
                        ),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap()
            });
            a_before_rx.recv().unwrap();
            assert!(
                carrick_vfs::host_size::test_resize_hook::window_read_lock_held(),
                "set_file_contents must hold WINDOWED read lock across write_all"
            );
            assert!(
                a_after_rx.try_recv().is_err(),
                "admitted ftruncate must not acquire WINDOWED write lock while set_file_contents writes"
            );
            assert!(
                a_entered_rx.try_recv().is_err(),
                "admitted ftruncate must not reach apply while set_file_contents holds its write admission"
            );
            let _ = b_proceed_guard.0.take().unwrap().send(());
            hb.join().unwrap();
            a_after_rx.recv().unwrap();
            let _ = a_proceed_guard.0.take().unwrap().send(());
            let ra = ha.join().unwrap();
            assert_eq!(ra, DispatchOutcome::errno(LINUX_ENOSYS));
            assert_eq!(
                size(&backing),
                12288,
                "set_file_contents must never extend past a concurrent admitted resize"
            );
        });
    }

    /// Codex r30 P0 4 (#2975): custom writable mounts implementing `truncate`
    /// without overriding `Vfs::check_truncate` must remain truncatable via
    /// `SYS_TRUNCATE`, while directories, FIFOs, and RLIMIT_FSIZE still reject.
    #[test]
    fn writable_mount_truncate_without_check_truncate_override_succeeds() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        struct DefaultCheckWritableWrap {
            inner: Box<dyn carrick_vfs::Vfs>,
        }
        impl carrick_vfs::Vfs for DefaultCheckWritableWrap {
            fn lookup(&self, path: &str) -> Result<carrick_vfs::Metadata, carrick_vfs::VfsError> {
                self.inner.lookup(path)
            }
            fn open(
                &self,
                path: &str,
                flags: carrick_vfs::OpenFlags,
                ctx: &carrick_vfs::OpenContext,
            ) -> Result<carrick_vfs::VfsHandle, carrick_vfs::VfsError> {
                self.inner.open(path, flags, ctx)
            }
            fn readdir(
                &self,
                path: &str,
            ) -> Result<Vec<carrick_vfs::DirEnt>, carrick_vfs::VfsError> {
                self.inner.readdir(path)
            }
            fn readlink(&self, path: &str) -> Result<std::path::PathBuf, carrick_vfs::VfsError> {
                self.inner.readlink(path)
            }
            fn truncate(&self, path: &str, len: u64) -> Result<(), carrick_vfs::VfsError> {
                self.inner.truncate(path, len)
            }
        }

        let mut run = Run::new();
        let rw = tempfile::tempdir().unwrap();
        std::fs::create_dir(rw.path().join("dir")).unwrap();
        std::fs::write(rw.path().join("reg"), b"abcdefgh").unwrap();
        let fifo_path = rw.path().join("fifo");
        let cfifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(cfifo.as_ptr(), 0o644) }, 0);

        run.dispatcher.register_mount(
            "/wrap",
            Box::new(DefaultCheckWritableWrap {
                inner: Box::new(carrick_vfs::BindVfs::new("/wrap", rw.path(), false)),
            }),
        );

        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/wrap/reg"), [PATH, 4, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(std::fs::read(rw.path().join("reg")).unwrap(), b"abcd");
        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/wrap/dir"), [PATH, 0, 0, 0, 0, 0]),
            DispatchOutcome::errno(LINUX_EISDIR)
        );
        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/wrap/fifo"), [PATH, 0, 0, 0, 0, 0]),
            DispatchOutcome::errno(LINUX_EINVAL)
        );
        assert_eq!(
            run.call(SYS_TRUNCATE, Some("/wrap/missing"), [PATH, 0, 0, 0, 0, 0]),
            DispatchOutcome::errno(LINUX_ENOENT)
        );
    }

    /// Codex r31 P0 3 (#2975): guest `openat(O_CREAT | O_RDONLY | O_TRUNC)`
    /// through a bind-mounted dangling symlink (and direct `BindVfs::open`)
    /// creates the target cleanly.
    #[test]
    fn bind_creat_rdonly_trunc_through_dangling_symlink_creates_target() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let rw = tempfile::tempdir().unwrap();
        let missing = rw.path().join("created_via_link");
        let link = rw.path().join("dangling");
        std::os::unix::fs::symlink("created_via_link", &link).unwrap();
        let direct_missing = rw.path().join("created_direct");
        let direct_link = rw.path().join("dangling_direct");
        std::os::unix::fs::symlink(&direct_missing, &direct_link).unwrap();
        let bind = carrick_vfs::BindVfs::new("/rw", rw.path(), false);
        let direct = carrick_vfs::Vfs::open(
            &bind,
            "/rw/dangling_direct",
            carrick_vfs::OpenFlags {
                read: true,
                write: false,
                create: true,
                excl: false,
                trunc: true,
                append: false,
                directory: false,
                nofollow: false,
                nonblock: false,
                cloexec: true,
                mode: 0o444,
            },
            &carrick_vfs::OpenContext::default(),
        );
        assert!(
            direct.is_ok(),
            "BindVfs::open(O_CREAT|O_RDONLY|O_TRUNC) through dangling symlink failed: {direct:?}"
        );
        assert_eq!(std::fs::metadata(&direct_missing).unwrap().len(), 0);

        run.dispatcher.register_mount("/rw", Box::new(bind));
        let flags = (carrick_abi::LINUX_O_CREAT
            | carrick_abi::LINUX_O_RDONLY
            | carrick_abi::LINUX_O_TRUNC) as u64;
        let out = run.call(
            SYS_OPENAT,
            Some("/rw/dangling"),
            [AT_FDCWD, PATH, flags, 0o444, 0, 0],
        );
        assert!(
            matches!(out, DispatchOutcome::Returned { value } if value >= 0),
            "openat(O_CREAT|O_RDONLY|O_TRUNC) through dangling symlink failed: {out:?}"
        );
        assert_eq!(std::fs::metadata(&missing).unwrap().len(), 0);
    }

    #[test]
    fn open_truncating_directories_returns_eisdir() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        std::fs::create_dir(run.scratch.path().join("existing_dir")).unwrap();
        let mounted = tempfile::tempdir().unwrap();
        std::fs::create_dir(mounted.path().join("existing_dir")).unwrap();
        run.dispatcher.register_mount(
            "/rw",
            Box::new(carrick_vfs::BindVfs::new("/rw", mounted.path(), false)),
        );

        for path in ["/existing_dir", "/rw/existing_dir"] {
            let flags = (carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_TRUNC) as u64;
            let result = run.call(SYS_OPENAT, Some(path), [AT_FDCWD, PATH, flags, 0, 0, 0]);
            assert_eq!(result, DispatchOutcome::errno(LINUX_EISDIR), "{path}");
        }
    }

    /// Codex r33 P0 4 (#2975): if a peer extends a windowed file beyond a
    /// growing `fallocate`'s target while `fallocate` waits for `WINDOWED`
    /// custody, `fallocate` must return `0` and preserve the longer EOF rather
    /// than failing `ENOSYS` as a shrink.
    #[test]
    fn fallocate_growth_returns_zero_when_peer_extends_beyond_target() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        const SYS_FALLOCATE: u64 = 47;
        let mut run = Run::new();
        let backing = run.rootfs_file("/win", 4096);
        let DispatchOutcome::Returned { value: fd1 } =
            run.open("/win", carrick_abi::LINUX_O_RDWR as u64)
        else {
            panic!("open fd1");
        };
        let DispatchOutcome::Returned { value: fd2 } =
            run.open("/win", carrick_abi::LINUX_O_RDWR as u64)
        else {
            panic!("open fd2");
        };
        let fd1 = fd1 as u64;
        let fd2 = fd2 as u64;
        let _reg = window(&run, &backing);
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let ctx = &ctx;
        let dispatcher = &run.dispatcher;
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::scope(|scope| {
            let (proceed_tx, proceed_rx) = std::sync::mpsc::sync_channel(1);
            struct ReleaseOnDrop(Option<std::sync::mpsc::SyncSender<()>>);
            impl Drop for ReleaseOnDrop {
                fn drop(&mut self) {
                    if let Some(tx) = self.0.take() {
                        let _ = tx.try_send(());
                    }
                }
            }
            let ha = scope.spawn(move || {
                carrick_vfs::host_size::test_resize_hook::install_before_resize_lock(
                    entered_tx, proceed_rx,
                );
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(
                            SYS_FALLOCATE,
                            SyscallArgs::from([fd1, 0, 0, 8192, 0, 0]),
                        ),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap()
            });
            let _release = ReleaseOnDrop(Some(proceed_tx));
            entered_rx.recv().unwrap();
            let mut mem_b =
                LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
            let tid_b = crate::thread::ThreadId::from_guest_supplied_tid(2);
            let reg_b = crate::thread::ThreadRegistry::new(tid_b);
            let futex_b = crate::thread::FutexTable::new();
            let rb = dispatcher
                .dispatch_threaded(
                    ctx,
                    SyscallRequest::new(SYS_FTRUNCATE, SyscallArgs::from([fd2, 16384, 0, 0, 0, 0])),
                    &mut mem_b,
                    &CompatReporter::default(),
                    crate::dispatch::ThreadCtx::new(tid_b, &reg_b, &futex_b),
                )
                .unwrap();
            assert_eq!(rb, DispatchOutcome::Returned { value: 0 });
            drop(_release);
            let ra = ha.join().unwrap();
            assert_eq!(
                ra,
                DispatchOutcome::Returned { value: 0 },
                "growing fallocate behind peer extension must return 0 rather than ENOSYS"
            );
            assert_eq!(size(&backing), 16384);
        });
    }

    #[test]
    fn materialized_ftruncate_serializes_concurrent_pwrite_across_rewrite_and_apply() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let run = Run::new();
        let plain = run.rootfs_file("/plain", 8192);
        let desc = OpenDescription::File {
            path: "/plain".to_string(),
            contents: FileContents::dense(vec![0x42; 8192]),
            offset: 0,
            writable: true,
            metadata: RootFsMetadata {
                path: std::path::PathBuf::from("/plain"),
                kind: RootFsEntryKind::File,
                mode: 0o644,
                size: 8192,
            },
            base: OpenDescriptionBase::new(0),
        };
        let DispatchOutcome::Returned { value: fd } = run.dispatcher.install_fd(desc, 0) else {
            panic!("install_fd");
        };
        let fd = fd as u64;
        struct ReleaseOnDrop(Option<std::sync::mpsc::SyncSender<()>>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.try_send(());
                }
            }
        }
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (proceed_tx, proceed_rx) = std::sync::mpsc::sync_channel(1);
        let (b_before_tx, b_before_rx) = std::sync::mpsc::sync_channel(1);
        let (b_after_tx, b_after_rx) = std::sync::mpsc::sync_channel(1);
        let ctx = run.dispatcher.capture_one_task_context().unwrap();
        let ctx = &ctx;
        let dispatcher = &run.dispatcher;
        std::thread::scope(|scope| {
            let mut proceed_guard = ReleaseOnDrop(Some(proceed_tx));
            let ha = scope.spawn(move || {
                super::test_materialized_resize_hook::install(entered_tx, proceed_rx);
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 4096]);
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(1);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(
                            SYS_FTRUNCATE,
                            SyscallArgs::from([fd, 4096, 0, 0, 0, 0]),
                        ),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap()
            });
            entered_rx.recv().unwrap();
            let hb = scope.spawn(move || {
                super::test_materialized_resize_hook::install_lock_signals(b_before_tx, b_after_tx);
                let mut mem =
                    LinearMemory::new(crate::memory::LINUX_IDENTITY_PAGE_BASE, vec![0; 8192]);
                let buf_va = crate::memory::LINUX_IDENTITY_PAGE_BASE;
                mem.write_bytes_raw(buf_va, &[0x5au8; 4096]).unwrap();
                let tid = crate::thread::ThreadId::from_guest_supplied_tid(2);
                let reg = crate::thread::ThreadRegistry::new(tid);
                let futex = crate::thread::FutexTable::new();
                dispatcher
                    .dispatch_threaded(
                        ctx,
                        SyscallRequest::new(
                            carrick_abi::syscall::nr::PWRITE64.raw(),
                            SyscallArgs::from([fd, buf_va, 4096, 4096, 0, 0]),
                        ),
                        &mut mem,
                        &CompatReporter::default(),
                        crate::dispatch::ThreadCtx::new(tid, &reg, &futex),
                    )
                    .unwrap()
            });
            b_before_rx
                .recv()
                .expect("pwrite64 must take materialized_resize lock");
            assert!(
                b_after_rx.try_recv().is_err(),
                "pwrite64 on OpenDescription::File must wait behind materialized_resize"
            );
            let _ = proceed_guard.0.take().unwrap().send(());
            b_after_rx.recv().unwrap();
            let ra = ha.join().unwrap();
            let rb = hb.join().unwrap();
            assert_eq!(ra, DispatchOutcome::Returned { value: 0 });
            assert_eq!(rb, DispatchOutcome::Returned { value: 4096 });
            let host_len = size(&plain);
            let file = dispatcher.open_file(fd as i32).unwrap();
            let open = crate::kernel::FileDescription::read_for_io(&file.description).unwrap();
            let OpenDescription::File {
                contents, metadata, ..
            } = &*open
            else {
                panic!("materialized");
            };
            let copy_len = contents.len().unwrap();
            assert_eq!(
                host_len, copy_len,
                "host backing len != materialized copy len"
            );
            assert_eq!(metadata.size as u64, copy_len);
            assert_eq!(host_len, 8192);
        });
    }

    const SYS_FALLOCATE: u64 = 47;
    const FALLOC_KEEP_SIZE: u64 = carrick_abi::LINUX_FALLOC_FL_KEEP_SIZE;
    const FALLOC_PUNCH_HOLE: u64 = carrick_abi::LINUX_FALLOC_FL_PUNCH_HOLE;
    const FALLOC_COLLAPSE_RANGE: u64 = carrick_abi::LINUX_FALLOC_FL_COLLAPSE_RANGE;
    const FALLOC_ZERO_RANGE: u64 = carrick_abi::LINUX_FALLOC_FL_ZERO_RANGE;
    const FALLOC_INSERT_RANGE: u64 = carrick_abi::LINUX_FALLOC_FL_INSERT_RANGE;
    const FALLOC_UNSHARE_RANGE: u64 = carrick_abi::LINUX_FALLOC_FL_UNSHARE_RANGE;

    /// A rootfs file whose bytes count up, so any shift, zeroing or
    /// truncation shows.
    fn counting_file(run: &Run, path: &str, len: usize) -> std::path::PathBuf {
        let host = run.rootfs_file(path, len);
        let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
        std::fs::write(&host, &bytes).unwrap();
        host
    }

    fn counting_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8 + 1).collect()
    }

    /// `actual` against `expected`, reporting the length and the first
    /// differing offset rather than both buffers.
    #[track_caller]
    fn assert_bytes(actual: &[u8], expected: &[u8], what: &str) {
        let first = actual.iter().zip(expected).position(|(a, e)| a != e);
        assert!(
            actual.len() == expected.len() && first.is_none(),
            "{what}: len {} (expected {}), first difference at {first:?}",
            actual.len(),
            expected.len()
        );
    }

    fn open_host_file(run: &mut Run, path: &str) -> u64 {
        let DispatchOutcome::Returned { value } = run.open(path, LINUX_O_RDWR) else {
            panic!("open {path}");
        };
        let file = run.dispatcher.open_file(value as i32).unwrap();
        assert!(matches!(
            &*crate::kernel::FileDescription::read_for_io(&file.description).unwrap(),
            OpenDescription::HostFile { .. }
        ));
        value as u64
    }

    /// Review P0 1 (#2975 r36): `fallocate(FALLOC_FL_COLLAPSE_RANGE)` of a
    /// host file no window maps. Red before: the hole-punch/collapse arm took
    /// the registry's read lock for the discard, did not consume it for a
    /// collapse, and fell into the growth arm, whose write lock on the same
    /// thread never returns: the syscall deadlocked (and wedged every later
    /// size change in the process). Now a collapse is a mode Carrick does not
    /// serve: a counted ENOSYS, decided before any lock, with the file
    /// unchanged.
    #[test]
    fn fallocate_collapse_range_of_an_unwindowed_host_file_answers_enosys_without_deadlock() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let host = counting_file(&run, "/plain", 16384);
        let fd = open_host_file(&mut run, "/plain");
        assert_eq!(
            run.call(
                SYS_FALLOCATE,
                None,
                [fd, FALLOC_COLLAPSE_RANGE, 0, 4096, 0, 0]
            ),
            DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
        );
        assert_bytes(
            &std::fs::read(&host).unwrap(),
            &counting_bytes(16384),
            "the file",
        );
        assert!(!carrick_vfs::host_size::held_by_current_thread());
    }

    /// Review P0 1 (#2975 r36): every `fallocate` mode Carrick cannot serve
    /// exactly is a counted ENOSYS that changes nothing, on a windowed host
    /// file and on one no window maps. Red before: `ZERO_RANGE` (with or
    /// without `KEEP_SIZE`), `INSERT_RANGE` and `UNSHARE_RANGE` answered 0;
    /// without `KEEP_SIZE` they extended the file, and none zeroed or shifted
    /// a byte.
    #[test]
    fn unserved_fallocate_modes_answer_enosys_and_change_nothing() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let windowed = counting_file(&run, "/windowed", 16384);
        let plain = counting_file(&run, "/plain", 16384);
        let _pin = window(&run, &windowed);
        let fds = [
            (open_host_file(&mut run, "/windowed"), &windowed),
            (open_host_file(&mut run, "/plain"), &plain),
        ];
        for (fd, host) in fds {
            for mode in [
                FALLOC_ZERO_RANGE,
                FALLOC_ZERO_RANGE | FALLOC_KEEP_SIZE,
                FALLOC_INSERT_RANGE,
                FALLOC_UNSHARE_RANGE,
                FALLOC_UNSHARE_RANGE | FALLOC_KEEP_SIZE,
                FALLOC_PUNCH_HOLE,
            ]
            .into_iter()
            .chain((fd == fds[0].0).then_some(FALLOC_COLLAPSE_RANGE))
            {
                assert_eq!(
                    run.call(SYS_FALLOCATE, None, [fd, mode, 4096, 8192, 0, 0]),
                    DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS),
                    "mode {mode:#x} on {}",
                    host.display()
                );
                assert_bytes(
                    &std::fs::read(host).unwrap(),
                    &counting_bytes(16384),
                    &format!("mode {mode:#x} on {}", host.display()),
                );
            }
        }
    }

    /// Review P0 1 (#2975 r36): `PUNCH_HOLE | KEEP_SIZE` of a host file is
    /// served exactly: the range reads back as zeros and the size holds; on
    /// a windowed file the door refuses it (ENOSYS) and nothing changes. Red
    /// before on a Linux host: the punch was a silent no-op that answered 0.
    #[test]
    fn host_file_hole_punch_zeroes_the_range_and_a_window_fences_it() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let windowed = counting_file(&run, "/windowed", 16384);
        let plain = counting_file(&run, "/plain", 16384);
        let _pin = window(&run, &windowed);
        let windowed_fd = open_host_file(&mut run, "/windowed");
        let plain_fd = open_host_file(&mut run, "/plain");
        let punch = FALLOC_PUNCH_HOLE | FALLOC_KEEP_SIZE;
        assert_eq!(
            run.call(SYS_FALLOCATE, None, [windowed_fd, punch, 4096, 8192, 0, 0]),
            DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
        );
        assert_bytes(
            &std::fs::read(&windowed).unwrap(),
            &counting_bytes(16384),
            "windowed",
        );
        // An unaligned range, running past the end of the file.
        assert_eq!(
            run.call(SYS_FALLOCATE, None, [plain_fd, punch, 1000, 20000, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        let mut expected = counting_bytes(16384);
        expected[1000..].fill(0);
        assert_bytes(
            &std::fs::read(&plain).unwrap(),
            &expected,
            "the punched file",
        );
        assert!(!carrick_vfs::host_size::held_by_current_thread());
    }

    /// Review P0 1 (#2975 r36): a hole punch of a materialized copy of a
    /// host file reaches the host file through the size door, then the
    /// copy. Red before: only the copy was zeroed (no writeback), so the
    /// host file kept its bytes, and on a windowed file the door was never
    /// asked.
    #[test]
    fn materialized_hole_punch_rewrites_the_host_file_through_the_door() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let run = Run::new();
        let install = |path: &str, host: &std::path::Path| {
            let bytes = std::fs::read(host).unwrap();
            let desc = OpenDescription::File {
                path: path.to_string(),
                contents: FileContents::dense(bytes.clone()),
                offset: 0,
                writable: true,
                metadata: RootFsMetadata {
                    path: std::path::PathBuf::from(path),
                    kind: RootFsEntryKind::File,
                    mode: 0o644,
                    size: bytes.len(),
                },
                base: OpenDescriptionBase::new(0),
            };
            let DispatchOutcome::Returned { value } = run.dispatcher.install_fd(desc, 0) else {
                panic!("install_fd {path}");
            };
            value as u64
        };
        let windowed = counting_file(&run, "/windowed", 8192);
        let plain = counting_file(&run, "/plain", 8192);
        let windowed_fd = install("/windowed", &windowed);
        let plain_fd = install("/plain", &plain);
        let _pin = window(&run, &windowed);
        let mut run = run;
        let punch = FALLOC_PUNCH_HOLE | FALLOC_KEEP_SIZE;
        let copy = |run: &Run, fd: u64| {
            let file = run.dispatcher.open_file(fd as i32).unwrap();
            let open = crate::kernel::FileDescription::read_for_io(&file.description).unwrap();
            let OpenDescription::File { contents, .. } = &*open else {
                panic!("materialized");
            };
            let mut bytes = vec![0u8; contents.len().unwrap() as usize];
            contents.read_at(0, &mut bytes).unwrap();
            bytes
        };
        assert_eq!(
            run.call(SYS_FALLOCATE, None, [windowed_fd, punch, 1000, 2000, 0, 0]),
            DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
        );
        assert_bytes(
            &std::fs::read(&windowed).unwrap(),
            &counting_bytes(8192),
            "windowed host",
        );
        assert_bytes(
            &copy(&run, windowed_fd),
            &counting_bytes(8192),
            "windowed copy",
        );

        assert_eq!(
            run.call(SYS_FALLOCATE, None, [plain_fd, punch, 1000, 2000, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        let mut expected = counting_bytes(8192);
        expected[1000..3000].fill(0);
        assert_bytes(&std::fs::read(&plain).unwrap(), &expected, "the host file");
        assert_bytes(&copy(&run, plain_fd), &expected, "the materialized copy");
    }

    /// Review P0 3 (#2975 r36): a read-only bind mount (`--volume
    /// host:guest:ro`) changes nothing on the host. Red before: `O_RDONLY |
    /// O_TRUNC` truncated the host file (through the size door's writable
    /// reopen, and on a Linux host already through the plain host open), and
    /// `O_CREAT` created a host file.
    #[test]
    fn a_read_only_bind_mount_never_truncates_or_creates_a_host_file() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let mounted = tempfile::tempdir().unwrap();
        let file = mounted.path().join("x");
        std::fs::write(&file, b"keep these bytes").unwrap();
        run.dispatcher.register_mount(
            "/ro",
            Box::new(carrick_vfs::BindVfs::new("/ro", mounted.path(), true)),
        );
        let o = |flags: u64| flags;
        for (path, flags, expected) in [
            (
                "/ro/x",
                o(carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_TRUNC),
                carrick_abi::LINUX_EROFS,
            ),
            (
                "/ro/x",
                o(carrick_abi::LINUX_O_RDONLY
                    | carrick_abi::LINUX_O_CREAT
                    | carrick_abi::LINUX_O_TRUNC),
                carrick_abi::LINUX_EROFS,
            ),
            (
                "/ro/x",
                o(carrick_abi::LINUX_O_WRONLY),
                carrick_abi::LINUX_EROFS,
            ),
            (
                "/ro/x",
                o(carrick_abi::LINUX_O_RDONLY
                    | carrick_abi::LINUX_O_CREAT
                    | carrick_abi::LINUX_O_EXCL),
                carrick_abi::LINUX_EEXIST,
            ),
            (
                "/ro/new",
                o(carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_CREAT),
                carrick_abi::LINUX_EROFS,
            ),
            (
                "/ro/new",
                o(carrick_abi::LINUX_O_RDONLY
                    | carrick_abi::LINUX_O_CREAT
                    | carrick_abi::LINUX_O_EXCL),
                carrick_abi::LINUX_EROFS,
            ),
        ] {
            assert_eq!(
                run.call(SYS_OPENAT, Some(path), [AT_FDCWD, PATH, flags, 0o644, 0, 0]),
                DispatchOutcome::errno(expected),
                "openat({path}, {flags:#o})"
            );
            assert_eq!(
                std::fs::read(&file).unwrap(),
                b"keep these bytes",
                "{path} {flags:#o}"
            );
            assert!(
                !mounted.path().join("new").exists(),
                "{path} {flags:#o} created a host file"
            );
        }
        // `O_CREAT` is decided from the name alone, before any host open: an
        // existing FIFO with no writer answers `EEXIST` at once (a host open
        // would block), a missing directory is `ENOENT`, and an existing
        // directory is `EISDIR` (`EEXIST` with `O_EXCL`).
        std::fs::create_dir(mounted.path().join("sub")).unwrap();
        let fifo =
            std::ffi::CString::new(mounted.path().join("fifo").as_os_str().as_encoded_bytes())
                .unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        for (path, flags, expected) in [
            (
                "/ro/fifo",
                o(carrick_abi::LINUX_O_RDONLY
                    | carrick_abi::LINUX_O_CREAT
                    | carrick_abi::LINUX_O_EXCL),
                carrick_abi::LINUX_EEXIST,
            ),
            (
                "/ro/missing/new",
                o(carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_CREAT),
                carrick_abi::LINUX_ENOENT,
            ),
            (
                "/ro/sub",
                o(carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_CREAT),
                carrick_abi::LINUX_EISDIR,
            ),
            (
                "/ro/sub",
                o(carrick_abi::LINUX_O_RDONLY
                    | carrick_abi::LINUX_O_CREAT
                    | carrick_abi::LINUX_O_EXCL),
                carrick_abi::LINUX_EEXIST,
            ),
        ] {
            assert_eq!(
                run.call(SYS_OPENAT, Some(path), [AT_FDCWD, PATH, flags, 0o644, 0, 0]),
                DispatchOutcome::errno(expected),
                "openat({path}, {flags:#o})"
            );
        }
        // An existing file opens read-only as named, `O_CREAT` or not.
        for flags in [
            o(carrick_abi::LINUX_O_RDONLY),
            o(carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_CREAT),
        ] {
            assert!(
                matches!(
                    run.call(SYS_OPENAT, Some("/ro/x"), [AT_FDCWD, PATH, flags, 0o644, 0, 0]),
                    DispatchOutcome::Returned { value } if value >= 0
                ),
                "{flags:#o}"
            );
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"keep these bytes");
    }

    /// #2975 r36 pre-review P0 1: a hole punch of a host-backed description
    /// (a memfd, or an unlinked file reopened through /proc/self/fd) acts on
    /// its own descriptor through the size door. Red before: the punch went
    /// by path, recreating the unlinked name, and never asked the door for
    /// a windowed descriptor.
    #[test]
    fn host_backed_hole_punch_acts_on_its_descriptor_and_never_recreates_a_name() {
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let install = |run: &Run, path: &str| {
            let host = counting_file(run, path, 8192);
            let backing = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&host)
                .unwrap();
            std::fs::remove_file(&host).unwrap();
            let pin = backing.try_clone().unwrap();
            let desc = OpenDescription::File {
                path: path.to_string(),
                contents: FileContents::host_backed(std::os::fd::OwnedFd::from(backing)),
                offset: 0,
                writable: true,
                metadata: RootFsMetadata {
                    path: std::path::PathBuf::from(path),
                    kind: RootFsEntryKind::File,
                    mode: 0o644,
                    size: 8192,
                },
                base: OpenDescriptionBase::new(0),
            };
            let DispatchOutcome::Returned { value } = run.dispatcher.install_fd(desc, 0) else {
                panic!("install_fd {path}");
            };
            (value as u64, host, pin)
        };
        let (plain_fd, plain_host, plain_pin) = install(&run, "/victim");
        let (windowed_fd, windowed_host, windowed_pin) = install(&run, "/windowed");
        let _window =
            carrick_vfs::host_size::record(std::os::fd::AsFd::as_fd(&windowed_pin)).unwrap();
        let punch = FALLOC_PUNCH_HOLE | FALLOC_KEEP_SIZE;
        let read_all = |file: &std::fs::File| {
            let mut bytes = vec![0u8; 8192];
            std::os::unix::fs::FileExt::read_exact_at(file, &mut bytes, 0).unwrap();
            bytes
        };
        assert_eq!(
            run.call(SYS_FALLOCATE, None, [windowed_fd, punch, 1000, 2000, 0, 0]),
            DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
        );
        assert_bytes(&read_all(&windowed_pin), &counting_bytes(8192), "windowed");
        assert_eq!(
            run.call(SYS_FALLOCATE, None, [plain_fd, punch, 1000, 2000, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        let mut expected = counting_bytes(8192);
        expected[1000..3000].fill(0);
        assert_bytes(&read_all(&plain_pin), &expected, "the punched descriptor");
        assert!(!plain_host.exists(), "the unlinked name was recreated");
        assert!(!windowed_host.exists(), "the unlinked name was recreated");

        // A resize of the same descriptions goes through their descriptors
        // too: a shrink of the windowed one is fenced and changes nothing,
        // the other resizes, and no name is ever recreated.
        assert_eq!(
            run.call(SYS_FTRUNCATE, None, [windowed_fd, 0, 0, 0, 0, 0]),
            DispatchOutcome::errno(carrick_abi::LINUX_ENOSYS)
        );
        assert_bytes(&read_all(&windowed_pin), &counting_bytes(8192), "windowed");
        assert_eq!(
            run.call(SYS_FTRUNCATE, None, [plain_fd, 4096, 0, 0, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(plain_pin.metadata().unwrap().len(), 4096);
        assert_eq!(
            run.call(SYS_FALLOCATE, None, [plain_fd, 0, 0, 16384, 0, 0]),
            DispatchOutcome::Returned { value: 0 }
        );
        assert_eq!(plain_pin.metadata().unwrap().len(), 16384);
        assert!(!plain_host.exists(), "a resize recreated the unlinked name");
        assert!(
            !windowed_host.exists(),
            "a resize recreated the unlinked name"
        );
    }

    /// #2975 r36 pre-review P1: `O_CREAT` of an existing file on a writable
    /// bind mount leaves its mode alone (only a file this open creates gets
    /// the guest's exact mode).
    #[test]
    fn o_creat_of_an_existing_bind_mounted_file_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let _window_guard = carrick_vfs::host_size::test_resize_hook::lock_window_tests();
        let mut run = Run::new();
        let mounted = tempfile::tempdir().unwrap();
        let file = mounted.path().join("x");
        std::fs::write(&file, b"bytes").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        run.dispatcher.register_mount(
            "/rw",
            Box::new(carrick_vfs::BindVfs::new("/rw", mounted.path(), false)),
        );
        let flags = carrick_abi::LINUX_O_RDONLY | carrick_abi::LINUX_O_CREAT;
        assert!(matches!(
            run.call(SYS_OPENAT, Some("/rw/x"), [AT_FDCWD, PATH, flags, 0o604, 0, 0]),
            DispatchOutcome::Returned { value } if value >= 0
        ));
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);
    }
}

#[test]
fn host_read_and_pipe_owner_wait_retry_full_count() {
    use carrick_el1_abi::{El1MmHandle, PortalOwnerWait, PortalWaitCause, ReservationMm};
    use std::cell::Cell;
    use std::num::NonZeroU64;

    struct BusyOnceWriteMem {
        wait: PortalOwnerWait,
        busy_page: u64,
        busy_fired: Cell<bool>,
        write_calls: Cell<usize>,
        data: std::collections::BTreeMap<u64, u8>,
    }
    impl carrick_guest_mem::GuestMemory for BusyOnceWriteMem {
        fn read_bytes_raw(&self, address: u64, length: usize) -> Result<Vec<u8>, MemoryError> {
            Err(MemoryError::OutOfBounds { address, length })
        }
        fn prepare_host_write_checked(
            &mut self,
            address: u64,
            length: usize,
        ) -> Result<(), MemoryError> {
            let end = address + length as u64;
            if address <= self.busy_page + 0xfff
                && end > self.busy_page
                && !self.busy_fired.replace(true)
            {
                return Err(MemoryError::OwnerWait(self.wait));
            }
            Ok(())
        }
        fn write_bytes_raw(&mut self, address: u64, bytes: &[u8]) -> Result<(), MemoryError> {
            self.write_calls.set(self.write_calls.get() + 1);
            let end = address + bytes.len() as u64;
            if address <= self.busy_page + 0xfff
                && end > self.busy_page
                && !self.busy_fired.replace(true)
            {
                return Err(MemoryError::OwnerWait(self.wait));
            }
            for (i, &b) in bytes.iter().enumerate() {
                self.data.insert(address + i as u64, b);
            }
            Ok(())
        }
    }
    impl CurrentMmMemory for BusyOnceWriteMem {}

    let handle = unsafe {
        El1MmHandle::from_admitted_owner(
            NonZeroU64::new(1).unwrap(),
            ReservationMm::new(2).unwrap(),
            NonZeroU64::new(3).unwrap(),
        )
    };
    let wait = unsafe { PortalOwnerWait::from_owner(handle, PortalWaitCause::Reservations, 7) };
    let buf: u64 = 0x20_0000;
    let payload: Vec<u8> = (0..64).map(|i| b'A' + (i % 26)).collect();

    // 1. SYS_READ on regular host file: Busy once -> OwnerMemoryWait with offset rewound, then full 64 bytes.
    let (mut dispatcher, fd, raw_fd) = host_file_fixture(&payload);
    // Rewind from write position back to 0.
    unsafe {
        libc::lseek(raw_fd, 0, libc::SEEK_SET);
    }
    let root = dispatcher.capture_one_task_context().unwrap();
    let mut mem = BusyOnceWriteMem {
        wait,
        busy_page: buf,
        busy_fired: Cell::new(false),
        write_calls: Cell::new(0),
        data: std::collections::BTreeMap::new(),
    };
    let req = SyscallRequest::new(63, SyscallArgs::from([fd as u64, buf, 64, 0, 0, 0]));
    let reporter = CompatReporter::default();
    let first = dispatcher
        .dispatch(&root, req, &mut mem, &reporter)
        .unwrap();
    assert_eq!(
        first,
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
        "SYS_READ Busy must return OwnerMemoryWait, got {first:?}"
    );
    assert_eq!(
        mem.write_calls.get(),
        0,
        "SYS_READ Busy must stop in prepare_host_write_checked before host read or write_bytes"
    );
    assert_eq!(
        host_offset(raw_fd),
        0,
        "SYS_READ Busy must leave host fd offset untouched without lseek"
    );
    let second = dispatcher
        .dispatch(&root, req, &mut mem, &reporter)
        .unwrap();
    assert_eq!(second, DispatchOutcome::Returned { value: 64 });
    let got: Vec<u8> = (0..64).map(|i| mem.data[&(buf + i)]).collect();
    assert_eq!(got, payload);

    // 2. SYS_PREAD64 on regular host file: Busy once -> OwnerMemoryWait, then full 64 bytes.
    let req_pread = SyscallRequest::new(67, SyscallArgs::from([fd as u64, buf, 64, 0, 0, 0]));
    mem.busy_fired.set(false);
    mem.write_calls.set(0);
    mem.data.clear();
    let first = dispatcher
        .dispatch(&root, req_pread, &mut mem, &reporter)
        .unwrap();
    assert_eq!(
        first,
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
        "SYS_PREAD64 Busy must return OwnerMemoryWait, got {first:?}"
    );
    assert_eq!(mem.write_calls.get(), 0);
    let second = dispatcher
        .dispatch(&root, req_pread, &mut mem, &reporter)
        .unwrap();
    assert_eq!(second, DispatchOutcome::Returned { value: 64 });
    let got: Vec<u8> = (0..64).map(|i| mem.data[&(buf + i)]).collect();
    assert_eq!(got, payload);

    // 3. In-zone pipe read_pipe_unprepared: Busy once -> OwnerMemoryWait without draining pipe, then full 16 bytes.
    let pipe: super::pipe::PipeRef = Arc::new(super::pipe::PipeInner::new_connected(1, 4096));
    pipe.write_bytes(&payload[..16]).unwrap();
    let mut pipe_mem = BusyOnceWriteMem {
        wait,
        busy_page: buf,
        busy_fired: Cell::new(false),
        write_calls: Cell::new(0),
        data: std::collections::BTreeMap::new(),
    };
    let authority = super::WaitFdAuthority::internal(super::InternalWaitKind::HostReadiness);
    let first =
        super::pipe::read_pipe_unprepared(&mut pipe_mem, buf, 16, &pipe, 0, authority.clone());
    assert_eq!(
        first,
        DispatchOutcome::OwnerMemoryWait { wait, committed: 0 },
        "read_pipe_unprepared Busy must return OwnerMemoryWait, got {first:?}"
    );
    let second = super::pipe::read_pipe_unprepared(&mut pipe_mem, buf, 16, &pipe, 0, authority);
    assert_eq!(second, DispatchOutcome::Returned { value: 16 });
    let got: Vec<u8> = (0..16).map(|i| pipe_mem.data[&(buf + i)]).collect();
    assert_eq!(got, payload[..16]);
}
