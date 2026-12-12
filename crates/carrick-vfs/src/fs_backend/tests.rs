use std::os::fd::AsRawFd;
use std::path::PathBuf;

use super::*;
#[cfg(target_os = "macos")]
use crate::rootfs::RootFs;
use carrick_abi::LINUX_ENFILE;

// -- shared scenarios, run against both backends -----------------

fn scenario_mkdir_then_stat<B: FsBackend>(b: &mut B) {
    b.make_dir("/var/lib/apt/lists/partial").unwrap();
    let entry = b.lookup("/var/lib/apt/lists/partial");
    assert!(matches!(entry, Some(OverlayEntry::Dir)), "got {entry:?}");
    let meta = b.metadata("/var/lib/apt/lists/partial").unwrap();
    assert_eq!(meta.kind, RootFsEntryKind::Directory);
}

fn scenario_open_create_write_read<B: FsBackend>(b: &mut B) {
    b.create_file("/tmp/example").unwrap();
    b.set_file_contents("/tmp/example", b"abcd".to_vec())
        .unwrap();
    let bytes = b.file_contents("/tmp/example").unwrap();
    assert_eq!(bytes, b"abcd");
}

fn scenario_file_head_matches_contents_prefix<B: FsBackend>(b: &mut B) {
    b.create_file("/bin/script").unwrap();
    b.set_file_contents("/bin/script", b"#!/bin/sh -e\nbody".to_vec())
        .unwrap();
    b.create_file("/bin/empty").unwrap();

    // Head == prefix of the full contents, for every clamp point.
    assert_eq!(b.file_head("/bin/script", 2).as_deref(), Some(&b"#!"[..]));
    assert_eq!(
        b.file_head("/bin/script", 256).as_deref(),
        Some(&b"#!/bin/sh -e\nbody"[..])
    );
    // Existence contract: Some(empty) for an existing empty file,
    // None exactly when file_contents is None.
    assert_eq!(b.file_head("/bin/empty", 256).as_deref(), Some(&[][..]));
    assert!(b.file_head("/bin/missing", 256).is_none());
}

fn scenario_unlink_hides_rootfs_path<B: FsBackend>(b: &mut B) {
    // Simulate a rootfs-backed path by tombstoning it; the
    // dispatcher does this in `unlinkat` for files that live in
    // the rootfs.
    b.mark_deleted("/etc/motd").unwrap();
    // Backend-agnostic observable: the path is no longer a readable file.
    // MemoryBackend records a tombstone (lookup -> Deleted); the
    // disk-authoritative HostFsBackend really removes it (lookup -> None).
    assert!(b.file_contents("/etc/motd").is_none());
    assert!(!matches!(
        b.lookup("/etc/motd"),
        Some(OverlayEntry::File(_))
    ));
}

#[test]
fn host_statfs_reports_the_open_backing_volume() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    let mut native = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `root_fd` is a live directory descriptor owned by `backend`, and
    // `native` points to writable storage for one `statvfs` result.
    let rc = unsafe { libc::fstatvfs(backend.root_fd.as_raw_fd(), native.as_mut_ptr()) };
    assert_eq!(
        rc,
        0,
        "fstatvfs failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: a zero return from fstatvfs initializes the complete structure.
    let native = unsafe { native.assume_init() };

    let reported = backend
        .statfs()
        .expect("a host-backed filesystem must report its storage authority");
    let filesystem_type = reported.f_type;
    let block_size = reported.f_bsize;
    let fragment_size = reported.f_frsize;
    let blocks = reported.f_blocks;
    let free_blocks = reported.f_bfree;
    let available_blocks = reported.f_bavail;
    let files = reported.f_files;
    let free_files = reported.f_ffree;
    let name_length = reported.f_namelen;

    assert_eq!(filesystem_type, carrick_abi::LINUX_OVERLAYFS_SUPER_MAGIC);
    assert_eq!(block_size, native.f_bsize as i64);
    assert_eq!(fragment_size, native.f_frsize as i64);
    assert_eq!(blocks, native.f_blocks as u64);
    // Capacity counters are live volume state. Other tests and host processes
    // may allocate or release blocks and inodes between the two fstatvfs calls,
    // so exact equality here would test global filesystem quiescence rather
    // than this backend's translation. Preserve the Linux statfs invariants
    // that the translated snapshot itself must satisfy.
    assert!(free_blocks <= blocks);
    assert!(available_blocks <= free_blocks);
    assert!(free_files <= files);
    assert_eq!(name_length, native.f_namemax as i64);
}

fn scenario_rename_overlay_file<B: FsBackend>(b: &mut B) {
    b.create_file("/tmp/src").unwrap();
    b.set_file_contents("/tmp/src", b"hello".to_vec()).unwrap();
    let moved = b.rename_overlay_entry("/tmp/src", "/tmp/dst").unwrap();
    assert!(moved.source_was_owned());
    assert_eq!(b.file_contents("/tmp/dst").as_deref(), Some(&b"hello"[..]));
    // Source no longer readable: MemoryBackend tombstones it, the
    // disk-authoritative HostFsBackend really renamed it away.
    assert!(b.file_contents("/tmp/src").is_none());
}

fn scenario_child_names_only_immediate<B: FsBackend>(b: &mut B) {
    b.make_dir("/var/lib/apt").unwrap();
    b.make_dir("/var/lib/apt/lists").unwrap();
    b.set_file_contents("/var/lib/apt/lists/lock", Vec::new())
        .unwrap();
    let mut names: Vec<String> = b
        .child_names("/var/lib/apt")
        .into_iter()
        .map(|(n, _, _)| n)
        .collect();
    names.sort();
    assert_eq!(names, vec!["lists".to_owned()]);
}

fn scenario_bounded_child_names_returns_only_limit_plus_one<B: FsBackend>(b: &mut B) {
    b.make_dir("/wide").unwrap();
    for index in 0..64 {
        b.create_file(&format!("/wide/entry-{index:02}")).unwrap();
    }
    let entries = b.child_names_bounded("/wide", 7).unwrap();
    assert_eq!(entries.len(), 8);
    assert!(entries.capacity() <= 8);
}

// -- MemoryBackend ------------------------------------------------

#[test]
fn memory_mkdir_then_stat() {
    scenario_mkdir_then_stat(&mut MemoryBackend::new());
}

#[test]
fn memory_open_create_write_read() {
    scenario_open_create_write_read(&mut MemoryBackend::new());
}

#[test]
fn memory_file_head_matches_contents_prefix() {
    scenario_file_head_matches_contents_prefix(&mut MemoryBackend::new());
}

#[test]
fn memory_unlink_hides_rootfs_path() {
    scenario_unlink_hides_rootfs_path(&mut MemoryBackend::new());
}

#[test]
fn memory_rename_overlay_file() {
    scenario_rename_overlay_file(&mut MemoryBackend::new());
}

#[test]
fn memory_child_names_only_immediate() {
    scenario_child_names_only_immediate(&mut MemoryBackend::new());
}

#[test]
fn memory_child_names_are_bounded_before_archive_sorting() {
    scenario_bounded_child_names_returns_only_limit_plus_one(&mut MemoryBackend::new());
}

#[cfg(target_os = "macos")]
#[test]
fn host_dirent_stream_preserves_names_types_and_inodes() {
    use std::os::unix::fs::MetadataExt;
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("file"), b"contents").unwrap();
    std::fs::create_dir(temp.path().join("subdir")).unwrap();
    std::os::unix::fs::symlink("file", temp.path().join("link")).unwrap();
    let backend = HostFsBackend::from_path(temp.path()).unwrap();
    let entries = backend
        .stream_dirents("/")
        .expect("host directory supports dirent-only reads");
    assert_eq!(entries.len(), 3);
    for (name, kind) in [
        ("file", RootFsEntryKind::File),
        ("subdir", RootFsEntryKind::Directory),
        ("link", RootFsEntryKind::Symlink),
    ] {
        let row = entries.iter().find(|row| row.name == name).unwrap();
        assert_eq!(row.metadata.kind, kind);
        assert_eq!(
            row.ino,
            std::fs::symlink_metadata(temp.path().join(name))
                .unwrap()
                .ino()
        );
        assert_eq!(
            row.metadata.size, 0,
            "dirent enumeration does not fetch file sizes"
        );
    }
}

#[cfg(target_os = "macos")]
#[test]
fn layered_dirent_stream_hides_memory_lower_sidecars() {
    let mut tar = tar::Builder::new(Vec::new());
    for name in ["visible", ".carrick-lnkown.hidden"] {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(0);
        tar.append_data(&mut header, name, std::io::empty())
            .unwrap();
    }
    let lower =
        RootFs::from_layers([crate::rootfs::LayerSource::Tar(tar.into_inner().unwrap())]).unwrap();
    let (upper, _scratch) = host_backend();
    let rows = try_layered_stream_dirents(&upper, Some(&lower), "/").unwrap();
    assert_eq!(
        rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(),
        ["visible"]
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_dirent_stream_refuses_marker_node_classification() {
    let (backend, _scratch) = host_backend();
    backend.create_file("/plain").unwrap();
    assert!(backend.stream_dirents("/").is_some());
    backend.create_socket("/socket", 0o600).unwrap();
    assert!(backend.stream_dirents("/").is_none());
    assert!(try_layered_stream_dirents(&backend, None, "/").is_none());
}

#[test]
fn layered_directory_entries_hide_internal_sidecar_names() {
    let b = MemoryBackend::new();
    b.make_dir("/dir").unwrap();
    b.create_file("/dir/visible").unwrap();
    b.create_file("/dir/.carrick-lnkown.visible").unwrap();

    let entries = layered_directory_entries(&b, None, "/dir").unwrap();
    let names: Vec<_> = entries.into_iter().map(|entry| entry.name).collect();

    assert_eq!(names, vec!["visible"]);
}

#[test]
fn memory_normalize_strips_root_and_collapses_dots() {
    assert_eq!(
        normalize("/var/lib/apt/lists/partial"),
        Some(PathBuf::from("var/lib/apt/lists/partial"))
    );
    assert_eq!(
        normalize("/var/./lib/../lib/apt"),
        Some(PathBuf::from("var/lib/apt"))
    );
    assert_eq!(normalize("/../escape"), None);
}

// -- HostFsBackend ------------------------------------------------

#[test]
fn hostfs_teardown_has_no_process_creation_surface() {
    let production = include_str!("host.rs");

    for forbidden in [
        "spawn_detached_reaper(",
        concat!("libc::posix_", "spawn("),
        concat!("libc::posix_", "spawn_file_actions_"),
        concat!("libc::posix_", "spawnattr_"),
        "std::process::Command::new",
        "\"/bin/rm\"",
    ] {
        assert!(
            !production.contains(forbidden),
            "hostfs teardown must not create a host subprocess through {forbidden}"
        );
    }
}

#[test]
fn background_discovery_cannot_retire_a_scratch_under_the_root_creation_lock() {
    let root = tempfile::TempDir::new().expect("discovery race root");
    let root_lock_path = root.path().join(".carrick.sweep.lock");
    let root_lock_file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&root_lock_path)
        .expect("open root creation lock");
    let mut root_lock = fd_lock::RwLock::new(root_lock_file);
    let root_guard = root_lock.write().expect("hold root creation lock");

    // Reproduce HostFsBackend::new_in's exact visible interval: the
    // TempDir and lockfile exist, but acquire_lockfile has not flocked the
    // per-run file yet. Only the root creation lock makes this live.
    let scratch = root.path().join("scratch-being-created");
    std::fs::create_dir(&scratch).expect("create in-flight scratch");
    std::fs::write(scratch.join(".carrick.lock"), b"")
        .expect("publish not-yet-flocked scratch lockfile");

    let before_root_lock = std::sync::Arc::new(std::sync::Barrier::new(2));
    let cleanup_complete = std::sync::Arc::new(std::sync::Barrier::new(2));
    enqueue_orphan_discovery_observed(
        root.path().to_path_buf(),
        ScratchDiscoveryObserver {
            before_root_lock: std::sync::Arc::clone(&before_root_lock),
            cleanup_complete: std::sync::Arc::clone(&cleanup_complete),
        },
    );
    before_root_lock.wait();

    assert!(
        scratch.exists(),
        "background discovery bypassed the root creation lock and retired a live scratch",
    );
    drop(root_guard);
    cleanup_complete.wait();
    assert!(
        !scratch.exists(),
        "background discovery did not run after the root creation lock was released",
    );
}

fn count_retired_entries(root: &Path) -> usize {
    let mut count = 0;
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            count += 1;
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(entry.path());
            }
        }
    }
    count
}

#[test]
fn repeated_short_runs_reduce_oldest_trash_without_async_worker() {
    let root = tempfile::TempDir::new().expect("checkpoint test root");
    let oldest = root.path().join(".carrick-trash-oldest");
    let newer = root.path().join(".carrick-trash-newer");
    for (path, entries) in [(&oldest, 600), (&newer, 50)] {
        std::fs::create_dir(path).expect("create trash tree");
        for index in 0..entries {
            std::fs::write(path.join(format!("entry-{index}")), b"").expect("seed trash entry");
        }
    }
    std::fs::File::open(&oldest)
        .expect("open oldest trash")
        .set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1)),
        )
        .expect("date oldest trash");
    std::fs::File::open(&newer)
        .expect("open newer trash")
        .set_times(
            std::fs::FileTimes::new()
                .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(2)),
        )
        .expect("date newer trash");

    let mut previous = count_retired_entries(root.path());
    for run in 0..16 {
        if previous == 0 {
            break;
        }
        let removed = cleanup_oldest_trash_checkpoint(root.path());
        let remaining = count_retired_entries(root.path());

        // The removed-count and exact/monotonic progress checks are the work budget.
        assert!((1..=256).contains(&removed), "run {run} removed {removed}");
        assert_eq!(
            previous - remaining,
            removed,
            "the filesystem tree must be the exact durable progress ledger"
        );
        assert!(
            remaining < previous,
            "every short carrier must make monotonic cleanup progress"
        );
        if run == 0 {
            assert_eq!(
                count_retired_entries(&newer),
                50,
                "the first checkpoint must spend its budget on the oldest trash"
            );
        }
        previous = remaining;
    }
    assert_eq!(previous, 0, "bounded checkpoints must converge the backlog");
}

#[test]
fn failed_metadata_lookup_consumes_cleanup_budget() {
    let root = tempfile::TempDir::new().expect("cleanup budget root");
    let missing = root.path().join("missing");
    let mut remaining = 1;

    assert_eq!(cleanup_tree_entries_bounded(&missing, &mut remaining), 0);
    assert_eq!(
        remaining, 0,
        "a failed metadata attempt must consume the bounded work budget"
    );
}

#[test]
fn failed_delete_attempt_consumes_cleanup_budget_without_counting_success() {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::TempDir::new().expect("cleanup delete budget root");
    let locked = root.path().join("locked");
    std::fs::create_dir(&locked).expect("create locked parent");
    let victim = locked.join("victim");
    std::fs::write(&victim, b"x").expect("create victim");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("lock parent");

    let mut remaining = 2;
    let removed = cleanup_tree_entries_bounded(&victim, &mut remaining);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
        .expect("unlock parent for tempfile cleanup");

    assert_eq!(removed, 0, "failed deletion is not a successful removal");
    assert_eq!(remaining, 0, "metadata + delete attempts consume budget");
    assert!(victim.exists());
}

#[test]
fn deep_retired_chain_makes_progress_each_checkpoint() {
    let root = tempfile::TempDir::new().expect("deep cleanup root");
    let retired = root.path().join(".carrick-trash-deep");
    std::fs::create_dir(&retired).expect("create retired root");
    let mut cursor = retired.clone();
    for _ in 0..200 {
        cursor = cursor.join("d");
        std::fs::create_dir(&cursor).expect("create deep level");
    }
    std::fs::write(cursor.join("leaf"), b"x").expect("create deep leaf");

    let before = count_retired_entries(root.path());
    let removed = cleanup_oldest_trash_checkpoint(root.path());
    let after = count_retired_entries(root.path());
    assert!(removed > 0, "deep cleanup must make durable progress");
    assert!(after < before, "deep cleanup must reduce the tree");
}

#[test]
fn wide_live_root_cannot_hide_retired_cleanup() {
    let root = tempfile::TempDir::new().expect("wide cleanup root");
    for index in 0..400 {
        std::fs::create_dir(root.path().join(format!("live-{index:04}")))
            .expect("create live directory");
    }
    let trash = root.path().join(SCRATCH_TRASH_DIRECTORY);
    std::fs::create_dir(&trash).expect("create dedicated trash directory");
    let retired = trash.join(".carrick-trash-hidden");
    std::fs::create_dir(&retired).expect("create retired tree");
    std::fs::write(retired.join("leaf"), b"x").expect("create retired leaf");

    assert!(
        cleanup_oldest_trash_checkpoint(root.path()) > 0,
        "wide live roots must not exhaust cleanup discovery"
    );
    assert!(!retired.exists());
}

#[test]
fn startup_orphan_discovery_is_bounded_on_a_wide_root() {
    let root = tempfile::TempDir::new().expect("wide discovery root");
    for index in 0..400 {
        std::fs::create_dir(root.path().join(format!("live-{index:04}")))
            .expect("create live directory");
    }
    ORPHAN_DISCOVERY_ENTRIES.with(|n| n.set(0));
    let _ = sweep_orphans(root.path());
    let inspected = ORPHAN_DISCOVERY_ENTRIES.with(|n| n.get());
    const { assert!(STARTUP_DISCOVERY_LIMIT < 400) };
    assert!(
        inspected <= STARTUP_DISCOVERY_LIMIT,
        "startup must inspect only a bounded root prefix: inspected {inspected}"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn immutable_oldest_tree_is_quarantined_without_starving_newer_trash() {
    use std::os::unix::ffi::OsStrExt;

    let root = tempfile::TempDir::new().expect("failed-prefix root");
    let oldest = root.path().join(".carrick-trash-oldest-blocked");
    let newer = root.path().join(".carrick-trash-newer-healthy");
    std::fs::create_dir(&oldest).expect("create blocked tree");
    std::fs::create_dir(&newer).expect("create healthy tree");
    let immutable = oldest.join("immutable");
    std::fs::write(&immutable, b"x").expect("create immutable entry");
    std::fs::write(newer.join("healthy"), b"x").expect("create healthy entry");
    let immutable_c = std::ffi::CString::new(immutable.as_os_str().as_bytes()).expect("path");
    assert_eq!(
        unsafe { libc::chflags(immutable_c.as_ptr(), libc::UF_IMMUTABLE) },
        0
    );

    let _ = cleanup_oldest_trash_checkpoint(root.path());
    assert!(!oldest.exists(), "blocked tree must leave eligible trash");
    assert!(root.path().join(".carrick-cleanup-failures").exists());
    assert!(cleanup_oldest_trash_checkpoint(root.path()) > 0);
    assert!(!newer.exists(), "healthy newer trash must still converge");

    for entry in walk_paths(root.path()) {
        if entry.file_name().is_some_and(|name| name == "immutable") {
            let path = std::ffi::CString::new(entry.as_os_str().as_bytes()).expect("path");
            let _ = unsafe { libc::chflags(path.as_ptr(), 0) };
        }
    }
}

#[cfg(target_os = "macos")]
fn walk_paths(root: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(path.clone());
            }
            paths.push(path);
        }
    }
    paths
}

fn host_backend() -> (HostFsBackend, tempfile::TempDir) {
    let scratch = tempfile::TempDir::new().unwrap();
    (HostFsBackend::from_path(scratch.path()).unwrap(), scratch)
}

#[cfg(target_os = "macos")]
#[test]
fn host_child_names_are_bounded_before_archive_sorting() {
    let (mut backend, _scratch) = host_backend();
    scenario_bounded_child_names_returns_only_limit_plus_one(&mut backend);
}

#[cfg(target_os = "macos")]
#[test]
fn open_trusted_dir_fd_trusts_only_byte_exact_paths() {
    let (b, _scratch) = host_backend();
    b.make_dir("/real").unwrap();
    b.make_dir("/real/sub").unwrap();
    b.symlink("real", "/alias").unwrap();
    b.create_file("/plain").unwrap();

    // Real contained directories (and the root itself) are trusted.
    assert!(b.open_trusted_dir_fd("/real").is_some());
    assert!(b.open_trusted_dir_fd("/real/sub").is_some());
    assert!(b.open_trusted_dir_fd("/").is_some());
    // A lexical normalization still lands on the byte-exact path.
    assert!(b.open_trusted_dir_fd("/real/../real/sub").is_some());

    // Never trusted: a symlink LEAF (O_NOFOLLOW), a symlink-REDIRECTED
    // chain (F_GETPATH differs from the guest spelling), a regular file
    // (O_DIRECTORY), and a missing path.
    assert!(b.open_trusted_dir_fd("/alias").is_none());
    assert!(b.open_trusted_dir_fd("/alias/sub").is_none());
    assert!(b.open_trusted_dir_fd("/plain").is_none());
    assert!(b.open_trusted_dir_fd("/missing").is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn device_marker_flips_dir_overlay_interference() {
    let (b, _scratch) = host_backend();
    assert!(!b.dir_has_overlay_interference("/"));
    b.create_device("/nulldev", 0o020666, 0x0103).unwrap();
    assert!(b.dir_has_overlay_interference("/"));
}

#[cfg(target_os = "macos")]
#[test]
fn host_backend_reexec_authority_reattaches_exact_root() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
    backend
        .set_file_contents("/handoff", b"same-root".to_vec())
        .unwrap();
    let authority = backend.native_reexec_authority().unwrap();
    let resumed = HostFsBackend::attach_for_reexec(&authority).unwrap();

    // Anonymous generation mappings have never crossed host self-reexec.
    // Reopening the same durable root must establish a new coherence cohort.
    assert!(!std::sync::Arc::ptr_eq(
        backend.cache_coherence(),
        resumed.cache_coherence()
    ));
    let fresh = resumed.coherence.current_generation();
    backend.coherence.bump_generation();
    assert_eq!(resumed.coherence.current_generation(), fresh);

    assert_eq!(
        resumed.file_contents("/handoff"),
        Some(b"same-root".to_vec())
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_backend_reexec_authority_rejects_substituted_root() {
    let scratch = tempfile::tempdir().unwrap();
    let other = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
    let mut authority = backend.native_reexec_authority().unwrap();
    authority.root_path = other.path().as_os_str().as_encoded_bytes().to_vec();

    assert!(HostFsBackend::attach_for_reexec(&authority).is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn host_backend_reexec_authority_transfers_ephemeral_cleanup() {
    let path = tempfile::tempdir().unwrap().keep();
    let backend = HostFsBackend::attach(&path, std::sync::Arc::default()).unwrap();
    let mut authority = backend.native_reexec_authority().unwrap();
    authority.cleanup_on_drop = true;
    drop(backend);

    let resumed = HostFsBackend::attach_for_reexec(&authority).unwrap();
    assert!(path.exists());
    drop(resumed);
    assert!(!path.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn fork_descendant_does_not_claim_reexec_cleanup_lock() {
    assert!(native_reexec_transfers_cleanup(41, 41, true));
    assert!(!native_reexec_transfers_cleanup(41, 42, true));
    assert!(!native_reexec_transfers_cleanup(41, 41, false));
}

#[test]
fn memory_backend_rejects_native_reexec_authority() {
    assert_eq!(
        MemoryBackend::new().native_reexec_authority(),
        Err(BackendError::Unsupported)
    );
}

#[cfg(target_os = "macos")]
#[test]
fn durability_reopen_distinguishes_unsupported_from_disk_failure() {
    let memory = MemoryBackend::new();
    assert_eq!(memory.reopen_for_durability("/missing"), Ok(None));

    let (host, _scratch) = host_backend();
    assert_eq!(
        host.reopen_for_durability("/missing"),
        Err(BackendError::Io),
        "a disk-backed reopen failure must not masquerade as unsupported"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn open_host_watch_fd_does_not_block_on_writerless_fifo() {
    let scratch = tempfile::TempDir::new().unwrap();
    let path = scratch.path().join("stress_fname");
    let cpath = cstring_from_osstr(path.as_os_str()).unwrap();
    assert_eq!(
        unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) },
        0,
        "mkfifo failed: {:?}",
        std::io::Error::last_os_error()
    );

    let fd = open_host_watch_fd(&path).unwrap();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    unsafe { libc::close(fd) };

    assert_ne!(flags, -1);
    assert_ne!(flags & libc::O_NONBLOCK, 0);
}

/// A cached entry whose inode is unchanged must be served from the cache
/// across content churn -- a directory gaining/losing children, a file
/// being appended -- with only the revalidating `fstatat`, never a refill.
///
/// Revalidation used to treat any ctime/mtime/size change as "stale" and
/// re-fill: `dir_fd_for` + a second `fstatat` + `openat` + `flistxattr` +
/// `close`. But those timestamps change on EVERY child create/unlink of a
/// directory, so a create/unlink loop (LTP `creat05`: 4096 `creat` +
/// `unlinkat`, 1,229 ms vs 410 ms under Docker) paid the whole xattr pass
/// TWICE per iteration for a parent whose kind/mode/owner never moved.
/// The only writers of the cached xattr-derived fields (mode override,
/// uid/gid, socket marker) are carrick's own, and each one bumps the
/// shared metadata generation; an entry stamped with the current
/// generation therefore still holds, and only its volatile fields
/// (size/times/nlink/on-disk mode) need the fresh `fstatat`.
#[cfg(target_os = "macos")]
#[test]
fn stat_cache_serves_unchanged_inodes_across_content_churn() {
    use std::os::unix::ffi::OsStrExt;

    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
    assert!(b.stat_cache_active());
    std::fs::create_dir(b.root_path.join("work")).unwrap();
    // 0o555 keeps the owner below rwx, so the guest mode lives in the
    // xattr override -- the field a refill would re-read.
    b.set_mode("/work", 0o555).unwrap();
    std::fs::write(b.root_path.join("work/log"), b"x").unwrap();
    b.set_mode("/work/log", 0o444).unwrap();

    assert_eq!(b.stat_cache_lookup("/work").unwrap().mode, 0o555);
    assert_eq!(b.stat_cache_lookup("/work/log").unwrap().size, 1);

    // Churn: the directory's mtime/ctime/size move, the file's mtime/
    // ctime/size move. Neither inode's identity or guest metadata does.
    std::fs::write(b.root_path.join("work/child"), b"y").unwrap();
    std::fs::remove_file(b.root_path.join("work/child")).unwrap();
    std::fs::write(b.root_path.join("work/log"), b"hello").unwrap();

    // Rewrite the overrides BEHIND the backend -- no carrick writer, so no
    // generation bump. A refill would read these; a cache hit must not.
    let raw = |rel: &str, mode: u32| {
        let abs = Path::new(b.root_prefix.as_deref().unwrap()).join(rel);
        let cpath = std::ffi::CString::new(abs.as_os_str().as_bytes()).unwrap();
        let v = mode.to_le_bytes();
        let rc = unsafe {
            carrick_portable::setxattr(
                cpath.as_ptr(),
                CARRICK_MODE_XATTR.as_ptr() as *const libc::c_char,
                v.as_ptr() as *const libc::c_void,
                v.len(),
                0,
            )
        };
        assert_eq!(
            rc,
            0,
            "raw setxattr {rel}: {:?}",
            std::io::Error::last_os_error()
        );
    };
    raw("work", 0o511);
    raw("work/log", 0o400);

    let dir = b.stat_cache_lookup("/work").unwrap();
    assert_eq!(dir.kind, RootFsEntryKind::Directory);
    assert_eq!(
        dir.mode, 0o555,
        "a churning directory must be served, not refilled"
    );
    let file = b.stat_cache_lookup("/work/log").unwrap();
    assert_eq!(
        file.mode, 0o444,
        "an appended file must be served, not refilled"
    );
    assert_eq!(file.size, 5, "...with its volatile fields fresh");

    // A carrick writer publishes through the generation: the next lookup
    // refills and sees the new override.
    b.set_mode("/work", 0o511).unwrap();
    b.set_mode("/work/log", 0o400).unwrap();
    assert_eq!(b.stat_cache_lookup("/work").unwrap().mode, 0o511);
    assert_eq!(b.stat_cache_lookup("/work/log").unwrap().mode, 0o400);
}

/// One cached directory must be anchored by exactly ONE host dirfd, however
/// many of its children are cached.
///
/// Every cached leaf used to open its OWN parent dirfd, so N cached
/// children of one directory pinned N identical host dirfds. On the cold
/// `go build` lane that meant 1,138 open dirfds across just 44 distinct
/// directories (759 of them the same `go/src/runtime`), and the
/// clear-on-fork in `stat_cache_get_or_fill` then closed all 1,138 one at a
/// time in every fork child — 74,253 host `close(2)` on the build, 7.4% of
/// every host syscall it made and the largest count lever in the
/// 2026-08-06 amplification ledger.
#[cfg(target_os = "macos")]
#[test]
fn stat_cache_anchors_one_parent_dirfd_per_directory() {
    use std::os::fd::AsRawFd;

    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
    assert!(
        b.stat_cache_active(),
        "the --fs host stat cache must be live for this assertion to mean anything"
    );
    std::fs::create_dir(b.root_path.join("pkg")).unwrap();
    for index in 0..24 {
        std::fs::write(b.root_path.join(format!("pkg/f{index}")), b"x").unwrap();
    }

    for index in 0..24 {
        assert!(
            b.stat_cache_lookup(&format!("/pkg/f{index}")).is_some(),
            "leaf {index} must be served by the stat cache"
        );
    }

    let map = b.stat_cache.lock();
    assert_eq!(map.len(), 24, "every leaf must be cached");
    let anchors: std::collections::HashSet<i32> = map
        .values()
        .map(|entry| entry.parent_fd.as_raw_fd())
        .collect();
    assert_eq!(
        anchors.len(),
        1,
        "24 cached leaves under one directory must share ONE host dirfd, got {}",
        anchors.len()
    );
}

/// Regression test for a type-mismatch bug at the `rename_overlay_entries`
/// xattr-sidecar callsite (`#[cfg(not(target_os = "macos"))]`, symlink
/// uid/gid/socket metadata riding along with a rename): `namei_leaf` returns
/// `Option<_>` while `ensure_parent_dirs` returns `Result<_, i32>`, so the
/// callsite's `if let (Some(_), Some(dp)) = (Option, Result)` could never
/// match the `Result` arm at all — it never type-checked, and being gated
/// out on macOS meant nothing here ever compiled it. Both sides are zipped
/// through `HostFsBackend::zip_sidecar_rename_endpoints` now; this exercises
/// that function directly, against a real filesystem, for all four
/// resolution combinations, so a wrong pairing shows up as a wrong
/// `Some`/`None` rather than only as a missing compile on a platform this
/// tree cannot build for.
#[test]
fn sidecar_rename_endpoints_skip_when_either_side_unresolved() {
    let outside = tempfile::TempDir::new().unwrap();
    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();

    // A plain file sitting where a destination sidecar's parent directory
    // would need to be created: `ensure_parent_dirs` must fail (ENOTDIR),
    // never silently succeed. Placed under `b.root_path`, the backend's
    // actual (randomly-named) scratch root -- `new_in` nests a fresh
    // `TempDir` inside the directory passed in, so paths must be joined
    // against `root_path`, not the outer `scratch_root`.
    std::fs::write(b.root_path.join("blocker"), b"x").unwrap();
    // An absolute symlink escaping the sandbox: `namei_leaf` must refuse a
    // path through it rather than resolve one.
    std::os::unix::fs::symlink(outside.path(), b.root_path.join("escape")).unwrap();

    assert!(
        b.namei_leaf(Path::new("anything")).is_some(),
        "a root-parented leaf must resolve"
    );
    assert!(
        b.ensure_parent_dirs(Path::new("sub/leaf")).is_ok(),
        "a fresh parent directory must be creatable"
    );
    assert!(
        b.namei_leaf(Path::new("escape/leaf")).is_none(),
        "a path through an escaping symlink must not resolve"
    );
    assert!(
        b.ensure_parent_dirs(Path::new("blocker/leaf")).is_err(),
        "a parent blocked by a plain file must not be creatable"
    );

    // Both sides resolve: the sidecar rename proceeds.
    assert!(
        HostFsBackend::zip_sidecar_rename_endpoints(
            b.namei_leaf(Path::new("anything")),
            b.ensure_parent_dirs(Path::new("sub2/leaf")),
        )
        .is_some(),
        "a resolved source and a creatable destination parent must pair"
    );
    // Source unresolved, destination fine: skip, never panic.
    assert!(
        HostFsBackend::zip_sidecar_rename_endpoints(
            b.namei_leaf(Path::new("escape/leaf")),
            b.ensure_parent_dirs(Path::new("sub3/leaf")),
        )
        .is_none(),
        "an unresolved source must skip the sidecar rename"
    );
    // Source fine, destination parent blocked: skip, never panic (this is
    // the exact branch the pre-fix code could never even reach).
    assert!(
        HostFsBackend::zip_sidecar_rename_endpoints(
            b.namei_leaf(Path::new("anything")),
            b.ensure_parent_dirs(Path::new("blocker/leaf")),
        )
        .is_none(),
        "an unresolvable destination parent must skip the sidecar rename, not panic"
    );
    // Both sides fail: skip.
    assert!(
        HostFsBackend::zip_sidecar_rename_endpoints(
            b.namei_leaf(Path::new("escape/leaf")),
            b.ensure_parent_dirs(Path::new("blocker/leaf")),
        )
        .is_none(),
        "two unresolved sides must skip the sidecar rename"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_watch_fds_caches_source_fd_for_stable_fifo() {
    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
    b.create_fifo("/stress_fname", 0o600).unwrap();

    let first = b.watch_fds("/stress_fname").unwrap();
    let second = b.watch_fds("/stress_fname").unwrap();

    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    for fd in [first[0].host_fd, second[0].host_fd] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        unsafe { libc::close(fd) };
        assert_ne!(flags, -1);
        assert_ne!(flags & libc::O_NONBLOCK, 0);
    }
    let guard = b.watch_res_cache.lock();
    let entry = guard.get("/stress_fname").expect("cached watch source");
    assert!(entry.source_fd.is_some());
    assert!(!entry.is_dir);
}

// -- fd-centric guest-open fast path (fast_open_for_guest) --------

#[cfg(target_os = "macos")]
#[test]
fn host_fast_open_serves_regular_file_fd_centrically() {
    let (b, _scratch) = host_backend();
    b.set_file_contents("/dir/file.txt", b"hello".to_vec())
        .unwrap();
    b.set_mode("/dir/file.txt", 0o640).unwrap();

    match b.fast_open_for_guest(Path::new("dir/file.txt"), false, false) {
        FastGuestOpen::Served { fd, stat, kind } => {
            use std::os::fd::AsRawFd;
            assert_eq!(kind, RootFsEntryKind::File);
            assert_eq!(stat.st_size, 5);
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            assert_ne!(flags, -1);
            // Served O_NONBLOCK: the dispatcher's invariant for every
            // host-backed fd (the guest's own flags live in the
            // description), and with the guest's own access mode.
            assert_ne!(flags & libc::O_NONBLOCK, 0);
            assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
        }
        _ => panic!("a plain regular file must take the fast path"),
    }

    // Through the trait surface: the served fd and the dispatch metadata
    // come from the SAME open — mode from the guest-mode xattr, size from
    // the same fstat — with no separate lookup/metadata walk.
    let (fd, md) = b
        .open_raw_fd_with_metadata("/dir/file.txt", false, false, false)
        .served()
        .unwrap();
    assert_eq!(md.kind, RootFsEntryKind::File);
    assert_eq!(md.mode, 0o640, "mode must come from the guest-mode xattr");
    assert_eq!(md.size, 5);
    let mut buf = [0u8; 8];
    let n = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    unsafe { libc::close(fd) };
    assert_eq!(&buf[..n as usize], b"hello");
}

#[cfg(target_os = "macos")]
#[test]
fn host_fast_open_symlink_leaf_falls_back_to_resolving_path() {
    let (b, _scratch) = host_backend();
    b.set_file_contents("/data/target.txt", b"via-link".to_vec())
        .unwrap();
    // ABSOLUTE target: the raw host openat would resolve it against the
    // HOST root; only the resolve_following + cap-std fallback re-roots
    // it under the guest root. O_NOFOLLOW makes the fast path hand it
    // back as the typed SymlinkLeaf outcome.
    b.symlink("/data/target.txt", "/link").unwrap();

    assert!(matches!(
        b.fast_open_for_guest(Path::new("link"), false, false),
        FastGuestOpen::SymlinkLeaf
    ));
    let fd = b
        .open_raw_fd("/link", false, false, false)
        .served()
        .unwrap();
    let mut buf = [0u8; 16];
    let n = unsafe { libc::pread(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    unsafe { libc::close(fd) };
    assert_eq!(&buf[..n as usize], b"via-link");
}

#[cfg(target_os = "macos")]
#[test]
fn host_fast_open_fifo_routes_to_nonblocking_open() {
    let (b, _scratch) = host_backend();
    b.create_fifo("/f", 0o600).unwrap();

    assert!(matches!(
        b.fast_open_for_guest(Path::new("f"), false, false),
        FastGuestOpen::Fifo
    ));
    // A read open of a writer-less FIFO must return immediately with a
    // NON-BLOCKING fd — a blocking open here wedges the dispatcher.
    let fd = b.open_raw_fd("/f", false, false, false).served().unwrap();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    let mut st: libc::stat = unsafe { core::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    unsafe { libc::close(fd) };
    assert_eq!(rc, 0);
    assert_eq!(
        st.st_mode as u32 & libc::S_IFMT as u32,
        libc::S_IFIFO as u32
    );
    assert_ne!(flags & libc::O_NONBLOCK, 0);
}

#[cfg(target_os = "macos")]
#[test]
fn host_open_create_and_trunc_keep_the_capstd_path() {
    let (b, _scratch) = host_backend();
    // O_CREAT on a missing path: the fast path serves existing files
    // only, so creation (including parent materialisation) must still
    // work via cap-std.
    let fd = b
        .open_raw_fd("/new/nested/file", true, true, false)
        .served()
        .unwrap();
    unsafe { libc::close(fd) };
    assert!(b.metadata("/new/nested/file").is_some());
    // O_TRUNC must truncate — the fast path is barred from truncating
    // opens by construction.
    b.set_file_contents("/t.txt", b"contents".to_vec()).unwrap();
    let fd = b.open_raw_fd("/t.txt", true, false, true).served().unwrap();
    unsafe { libc::close(fd) };
    assert_eq!(b.metadata("/t.txt").unwrap().size, 0);
}

#[cfg(target_os = "macos")]
#[test]
fn host_fast_open_containment_failure_falls_back_without_serving() {
    let (b, _scratch) = host_backend();
    let outside = tempfile::TempDir::new().unwrap();
    std::fs::write(outside.path().join("leak.txt"), b"host bytes").unwrap();
    // An intermediate ABSOLUTE symlink pointing at a HOST directory. The
    // guest re-roots it (its target is missing in the guest), so no lane may
    // ever let the host kernel resolve the whole path from the sandbox root:
    // that follows the link out of the sandbox. Every outcome but `Served`
    // is exact here; the assertion holds with or without debug assertions
    // (`cargo test --release`), because it no longer leans on a
    // debug-only F_GETPATH proof.
    b.symlink(outside.path().to_str().unwrap(), "/esc").unwrap();
    assert!(matches!(
        b.fast_open_for_guest(Path::new("esc/leak.txt"), false, false),
        FastGuestOpen::Fallback
    ));
    assert!(
        b.open_raw_fd("/esc/leak.txt", false, false, false)
            .served()
            .is_none()
    );
    // A non-truncating O_RDWR open would hand the guest a WRITABLE host fd.
    assert!(matches!(
        b.fast_open_for_guest(Path::new("esc/leak.txt"), true, false),
        FastGuestOpen::Fallback
    ));
    assert!(
        b.open_raw_fd("/esc/leak.txt", true, false, false)
            .served()
            .is_none()
    );
    assert!(b.metadata("/esc/leak.txt").is_none());
    assert!(matches!(
        b.fast_open_for_guest(Path::new("esc/leak.txt"), true, true),
        FastGuestOpen::Fallback
    ));
    assert!(
        b.open_raw_fd("/esc/leak.txt", true, false, true)
            .served()
            .is_none()
    );
    assert_eq!(
        std::fs::read(outside.path().join("leak.txt")).unwrap(),
        b"host bytes"
    );
}

/// An intermediate ABSOLUTE symlink whose target is the sandbox root's own
/// host path. The guest re-roots it to a path that does not exist, so the
/// only exact answer is a miss. The host kernel's resolution lands INSIDE the
/// sandbox, so an `F_GETPATH` prefix check accepts the fd: the open and stat
/// lanes must never let the host kernel resolve the path at all, in any
/// build profile.
#[cfg(target_os = "macos")]
#[test]
fn host_fast_open_containment_never_resolves_absolute_symlink_on_host() {
    let (b, scratch) = host_backend();
    b.set_file_contents("/inner/leak.txt", b"sandbox bytes".to_vec())
        .unwrap();
    let root_abs = std::fs::canonicalize(scratch.path()).unwrap();
    b.symlink(root_abs.join("inner").to_str().unwrap(), "/alias")
        .unwrap();

    for (write, trunc) in [(false, false), (true, false), (true, true)] {
        assert!(
            !matches!(
                b.fast_open_for_guest(Path::new("alias/leak.txt"), write, trunc),
                FastGuestOpen::Served { .. }
            ),
            "fast open (write={write}, trunc={trunc}) served a host-resolved fd"
        );
        assert!(
            b.open_raw_fd("/alias/leak.txt", write, false, trunc)
                .served()
                .is_none(),
            "open (write={write}, trunc={trunc}) served a host-resolved fd"
        );
    }
    assert!(b.metadata("/alias/leak.txt").is_none());
    assert!(b.lookup("/alias/leak.txt").is_none());
    assert_eq!(
        b.file_contents("/inner/leak.txt").unwrap(),
        b"sandbox bytes"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_truncating_open_reroots_leaf_symlink_and_returns_empty_metadata() {
    use std::os::fd::FromRawFd;

    let (b, _scratch) = host_backend();
    b.set_file_contents("/dir/file", b"payload".to_vec())
        .unwrap();
    b.symlink("/dir/file", "/link").unwrap();
    assert!(matches!(
        b.fast_open_for_guest(Path::new("link"), true, true),
        FastGuestOpen::SymlinkLeaf
    ));
    assert_eq!(b.file_contents("/dir/file").unwrap(), b"payload");
    let (fd, metadata) = b
        .open_raw_fd_with_metadata("/link", true, false, true)
        .served()
        .unwrap();
    // SAFETY: the backend transfers this descriptor to the caller.
    let _fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    assert_eq!(metadata.size, 0);
    assert!(b.file_contents("/dir/file").unwrap().is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn host_fast_open_rejects_unicode_aliased_name() {
    let (b, _scratch) = host_backend();
    b.set_file_contents("/caf\u{e9}.txt", b"nfc".to_vec())
        .unwrap();
    // NFD spelling of the same name: macOS's normalizing VFS aliases it
    // to the NFC file, but the Linux byte-exact view is "different
    // (absent) file" — the fast path must refuse to serve it and defer
    // to the slow path's existing semantics.
    assert!(matches!(
        b.fast_open_for_guest(Path::new("cafe\u{301}.txt"), false, false),
        FastGuestOpen::Fallback
    ));
}

/// Deep-path (> PATH_MAX) operations: a guest that mkdir/chdir's its way
/// deeper than the kernel's 4096-byte per-call limit (Go os
/// TestGetwdDeep / TestRemoveAllLongPath) must keep working. On Linux
/// this exercises the chunked `openat` descent (`HostFsBackend::at`); on
/// macOS cap-std's per-component resolver already handles it (the test
/// pins both).
#[test]
fn host_deep_path_ops_beyond_path_max() {
    let scratch = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::from_path(scratch.path()).unwrap();
    let name = "a".repeat(200);
    let mut path = String::new();
    for depth in 0..25 {
        path.push('/');
        path.push_str(&name);
        b.make_dir(&path)
            .unwrap_or_else(|e| panic!("make_dir depth {depth} len {}: {e:?}", path.len()));
        assert!(
            matches!(b.lookup_kind(&path), Some(OverlayEntryKind::Dir)),
            "lookup_kind at len {}",
            path.len()
        );
        assert!(
            b.metadata(&path).is_some(),
            "metadata at len {}",
            path.len()
        );
        assert!(
            b.real_stat(&path, false).is_some(),
            "real_stat at len {}",
            path.len()
        );
    }
    // File create/read/remove and readdir at > PATH_MAX depth.
    let file = format!("{path}/hello.txt");
    b.set_file_contents(&file, b"deep".to_vec()).unwrap();
    assert_eq!(b.file_contents(&file).as_deref(), Some(&b"deep"[..]));
    let names: Vec<String> = b
        .child_names(&path)
        .into_iter()
        .map(|(n, _, _)| n)
        .collect();
    assert_eq!(names, vec!["hello.txt".to_owned()]);
    let fd = b.open_raw_fd(&file, false, false, false).served().unwrap();
    unsafe { libc::close(fd) };
    assert!(b.remove_entry(&file));
    assert!(b.metadata(&file).is_none());
    // RemoveAll-style ascent: unlink the deepest dir, then its parent.
    assert!(b.remove_entry(&path), "remove_entry deepest dir");
    let parent = &path[..path.len() - (name.len() + 1)];
    assert!(b.remove_entry(parent), "remove_entry parent dir");
}

#[test]
fn host_checked_remove_distinguishes_unlink_failure_from_absence() {
    let (b, _scratch) = host_backend();
    b.make_dir("/occupied").unwrap();
    b.set_file_contents("/occupied/child", b"still-live".to_vec())
        .unwrap();

    assert_eq!(
        b.remove_entry_checked("/occupied"),
        Err(BackendError::Io),
        "a non-empty durable directory is a real cleanup failure, not absence"
    );
    assert_eq!(b.remove_entry_checked("/absent"), Ok(false));
    assert_eq!(b.remove_entry_checked("/"), Err(BackendError::Invalid));
}

#[cfg(target_os = "macos")]
#[test]
fn authority_root_mode_roundtrip_uses_root_fd() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    backend.set_mode("/", 0o555).unwrap();
    assert_eq!(fget_mode_xattr(backend.root_fd.as_raw_fd()), Some(0o555));
    backend.set_mode("/", 0o755).unwrap();
    assert_eq!(fget_mode_xattr(backend.root_fd.as_raw_fd()), None);
    let mut stat: libc::stat = unsafe { core::mem::zeroed() };
    assert_eq!(
        unsafe { libc::fstat(backend.root_fd.as_raw_fd(), &mut stat) },
        0
    );
    assert_eq!(stat.st_mode as u32 & 0o777, 0o755);
}

#[test]
fn authority_attached_handles_observe_directory_rename() {
    let scratch = tempfile::tempdir().unwrap();
    let first = HostFsBackend::from_path(scratch.path()).unwrap();
    let second = HostFsBackend::attach(
        scratch.path(),
        std::sync::Arc::clone(first.cache_coherence()),
    )
    .unwrap();
    first.make_dir("/old").unwrap();
    first
        .set_file_contents("/old/file", b"data".to_vec())
        .unwrap();
    assert_eq!(first.file_contents("/old/file").unwrap(), b"data");
    assert!(
        second
            .rename_overlay_entry("/old", "/new")
            .unwrap()
            .source_was_owned()
    );
    assert!(first.file_contents("/old/file").is_none());
    assert_eq!(first.file_contents("/new/file").unwrap(), b"data");
}

#[test]
fn host_rename_distinguishes_unowned_source_from_operation_error() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/dir").unwrap();
    assert_eq!(
        backend.rename_overlay_entry("/missing", "/new").unwrap(),
        OverlayRenameOutcome::NotOwned
    );

    backend
        .set_file_contents("/file", b"data".to_vec())
        .unwrap();
    assert_eq!(
        backend.rename_overlay_entry("/file", "/dir"),
        Err(BackendError::Namespace(carrick_abi::LINUX_EISDIR))
    );
    assert_eq!(
        backend.file_contents("/file").as_deref(),
        Some(b"data".as_slice())
    );
}

#[test]
fn authority_directory_symlink_retarget_drops_cached_alias() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    backend.make_dir("/a").unwrap();
    backend.make_dir("/b").unwrap();
    backend.set_file_contents("/a/file", b"a".to_vec()).unwrap();
    backend.set_file_contents("/b/file", b"b".to_vec()).unwrap();
    backend.symlink("a", "/alias").unwrap();
    assert_eq!(backend.file_contents("/alias/file").unwrap(), b"a");
    assert!(backend.remove_entry("/alias"));
    backend.symlink("b", "/alias").unwrap();
    assert_eq!(backend.file_contents("/alias/file").unwrap(), b"b");
}

#[test]
fn authority_fast_fs_disabled_keeps_namei_functional() {
    let scratch = tempfile::tempdir().unwrap();
    let mut backend = HostFsBackend::from_path(scratch.path()).unwrap();
    backend.fast_fs = false;
    backend.make_dir("/dir").unwrap();
    backend
        .set_file_contents("/dir/file", b"data".to_vec())
        .unwrap();
    assert_eq!(backend.file_contents("/dir/file").unwrap(), b"data");
    assert_eq!(backend.child_names("/dir").len(), 1);
}

#[test]
fn authority_nested_listings_have_independent_offsets() {
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    for n in 0..2000 {
        std::fs::write(scratch.path().join(format!("file-{n:04}")), b"").unwrap();
    }
    let mut nested = false;
    let names = backend
        .read_dir_entries(Path::new(""), |name, _, _| {
            if !nested {
                nested = true;
                let inner = backend.child_names("/");
                assert_eq!(inner.len(), 2000);
            }
            Some(name.to_bytes().to_vec())
        })
        .unwrap();
    assert_eq!(
        names.len(),
        2000,
        "nested enumeration must not consume the outer cursor"
    );
}

#[test]
fn authority_chmod_symlink_never_changes_host_target() {
    use std::os::unix::fs::PermissionsExt as _;
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    std::fs::write(&victim, b"outside").unwrap();
    std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    std::os::unix::fs::symlink(&victim, scratch.path().join("link")).unwrap();
    let _ = backend.set_mode("/link", 0o444);
    assert_eq!(
        std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn authority_owner_alias_targets_scratch_inode() {
    let outside = tempfile::tempdir().unwrap();
    let victim = outside.path().join("victim");
    std::fs::write(&victim, b"outside").unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();
    let rel = outside.path().strip_prefix("/").unwrap();
    std::fs::create_dir_all(scratch.path().join(rel)).unwrap();
    std::fs::write(scratch.path().join(rel).join("victim"), b"inside").unwrap();
    std::os::unix::fs::symlink(outside.path(), scratch.path().join("alias")).unwrap();
    backend
        .set_owner("/alias/victim", Some(NsUid::new(1234)), None)
        .unwrap();
    let host = std::fs::File::open(&victim).unwrap();
    assert_eq!(
        fget_owner_xattr(host.as_raw_fd()).0,
        None,
        "host target must retain metadata"
    );
    let inner = std::fs::File::open(scratch.path().join(rel).join("victim")).unwrap();
    assert_eq!(
        fget_owner_xattr(inner.as_raw_fd()).0,
        Some(NsUid::new(1234))
    );
}

#[test]
fn host_mkdir_then_stat() {
    let (mut b, _scratch) = host_backend();
    scenario_mkdir_then_stat(&mut b);
}

#[cfg(target_os = "macos")]
#[test]
fn host_open_create_write_read() {
    let (mut b, _scratch) = host_backend();
    scenario_open_create_write_read(&mut b);
}

#[cfg(target_os = "macos")]
#[test]
fn host_file_head_matches_contents_prefix() {
    let (mut b, _scratch) = host_backend();
    scenario_file_head_matches_contents_prefix(&mut b);
}

#[cfg(target_os = "macos")]
#[test]
fn host_file_head_follows_symlinks_like_file_contents() {
    // The execve path resolves symlinked executables (busybox/coreutils)
    // through the SAME layered reader for the existence probe and the
    // loader read; the bounded head must follow the link identically.
    let (b, _scratch) = host_backend();
    b.create_file("/bin/tool").unwrap();
    b.set_file_contents("/bin/tool", b"\x7fELF-payload".to_vec())
        .unwrap();
    b.symlink("tool", "/bin/alias").unwrap();

    assert_eq!(
        b.file_head("/bin/alias", 4).as_deref(),
        Some(&b"\x7fELF"[..])
    );
    assert_eq!(
        b.file_head("/bin/alias", 4),
        b.file_contents("/bin/alias").map(|mut v| {
            v.truncate(4);
            v
        })
    );
}

#[cfg(target_os = "macos")]
#[test]
fn attach_shares_an_existing_scratch_across_handles() {
    // exec relies on this: a second backend attached to the same on-disk
    // scratch sees the first's writes (the shared container overlay).
    let scratch = tempfile::TempDir::new().unwrap();
    let a = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
    a.set_file_contents("/hello", b"world".to_vec()).unwrap();
    let b =
        HostFsBackend::attach(scratch.path(), std::sync::Arc::clone(a.cache_coherence())).unwrap();
    assert_eq!(b.file_contents("/hello").as_deref(), Some(&b"world"[..]));
}

#[cfg(target_os = "macos")]
#[test]
fn host_new_in_parallel_allocation_survives_sweeper() {
    let root = tempfile::TempDir::new().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let root = root.path();
            scope.spawn(move || {
                for _ in 0..16 {
                    let _backend = HostFsBackend::new_in(root).unwrap();
                }
            });
        }
    });
}

#[cfg(target_os = "macos")]
#[test]
fn host_seed_from_rootfs_materializes_through_cap_dir() {
    let mut tar = tar::Builder::new(Vec::new());
    let mut dir_header = tar::Header::new_gnu();
    dir_header.set_entry_type(tar::EntryType::Directory);
    dir_header.set_mode(0o755);
    dir_header.set_size(0);
    tar.append_data(&mut dir_header, "etc/", std::io::empty())
        .unwrap();

    let data = b"seeded\n";
    let mut file_header = tar::Header::new_gnu();
    file_header.set_entry_type(tar::EntryType::Regular);
    file_header.set_mode(0o640);
    file_header.set_size(data.len() as u64);
    tar.append_data(&mut file_header, "etc/motd", &data[..])
        .unwrap();

    let mut link_header = tar::Header::new_gnu();
    link_header.set_entry_type(tar::EntryType::Symlink);
    link_header.set_mode(0o777);
    link_header.set_size(0);
    link_header.set_link_name("motd").unwrap();
    tar.append_data(&mut link_header, "etc/current", std::io::empty())
        .unwrap();

    let rootfs =
        RootFs::from_layers([crate::rootfs::LayerSource::Tar(tar.into_inner().unwrap())]).unwrap();
    let (mut backend, _scratch) = host_backend();
    backend.seed_from_rootfs(&rootfs).unwrap();

    assert!(matches!(backend.lookup("/etc"), Some(OverlayEntry::Dir)));
    assert!(
        matches!(backend.lookup("/etc/motd"), Some(OverlayEntry::File(ref b)) if b == b"seeded\n")
    );
    let link = backend.read_link("/etc/current").unwrap();
    assert_eq!(link, "motd");
    assert_eq!(
        backend.metadata("/etc/current").unwrap().kind,
        RootFsEntryKind::Symlink
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_unlink_hides_rootfs_path() {
    let (mut b, _scratch) = host_backend();
    scenario_unlink_hides_rootfs_path(&mut b);
}

#[cfg(target_os = "macos")]
#[test]
fn host_rename_overlay_file() {
    let (mut b, _scratch) = host_backend();
    scenario_rename_overlay_file(&mut b);
}

#[cfg(target_os = "macos")]
#[test]
fn host_child_names_only_immediate() {
    let (mut b, _scratch) = host_backend();
    scenario_child_names_only_immediate(&mut b);
}

#[cfg(target_os = "macos")]
#[test]
fn host_open_raw_fd_then_set_mode_visible_via_fget_xattr() {
    // Mirrors the openat(O_CREAT)+fstat path: create+open a real fd, set
    // the guest mode, then read it back from THAT fd (what fstat does).
    let (b, _scratch) = host_backend();
    let fd = b
        .open_raw_fd("/g", true, true, true)
        .served()
        .expect("open_raw_fd");
    b.set_mode("/g", 0o041).unwrap();
    assert_eq!(fget_mode_xattr(fd), Some(0o041), "fstat-side xattr read");
    unsafe { libc::close(fd) };
}

#[cfg(target_os = "macos")]
#[test]
fn host_readonly_open_upgrades_in_place_for_shared_map() {
    let (b, _scratch) = host_backend();
    b.set_file_contents("/g", b"hvf maxprot\n".to_vec())
        .unwrap();
    let fd = b
        .open_raw_fd("/g", false, false, false)
        .served()
        .expect("open_raw_fd");
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    let identity = host_dir_identity(fd).unwrap();
    // Consume four bytes so the upgrade has an offset to carry over.
    let mut head = [0u8; 4];
    assert_eq!(unsafe { libc::read(fd, head.as_mut_ptr().cast(), 4) }, 4);

    assert!(b.upgrade_host_fd_for_shared_map(fd));
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert_eq!(
        flags & libc::O_ACCMODE,
        libc::O_RDWR,
        "same number, now writable"
    );
    assert_ne!(flags & libc::O_NONBLOCK, 0);
    assert_ne!(
        unsafe { libc::fcntl(fd, libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    assert_eq!(
        host_dir_identity(fd).unwrap(),
        identity,
        "pinned to the same inode"
    );
    assert_eq!(
        unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) },
        4,
        "offset carried over"
    );
    let mut rest = [0u8; 8];
    assert_eq!(unsafe { libc::read(fd, rest.as_mut_ptr().cast(), 8) }, 8);
    assert_eq!(&rest, b"maxprot\n");
    // Idempotent on an already-writable fd.
    assert!(b.upgrade_host_fd_for_shared_map(fd));
    unsafe { libc::close(fd) };

    // A regular file OUTSIDE the backend's root (the shape of the
    // immutable layer store) is refused and left untouched.
    let outside = tempfile::NamedTempFile::new().unwrap();
    let path = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
        outside.path().as_os_str(),
    ))
    .unwrap();
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    assert!(fd >= 0);
    assert!(!b.upgrade_host_fd_for_shared_map(fd));
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDONLY);
    unsafe { libc::close(fd) };
}

#[cfg(target_os = "macos")]
#[test]
fn host_lookup_kind_fast_cases_preserve_symlink_fallback() {
    let scratch = tempfile::TempDir::new().unwrap();
    std::fs::write(scratch.path().join("file"), b"x").unwrap();
    std::fs::create_dir(scratch.path().join("dir")).unwrap();
    std::os::unix::fs::symlink("file", scratch.path().join("link")).unwrap();
    let b = HostFsBackend::from_path(scratch.path()).unwrap();

    assert_eq!(b.lookup_kind("/file"), Some(OverlayEntryKind::File));
    assert_eq!(b.lookup_kind("/dir"), Some(OverlayEntryKind::Dir));
    assert_eq!(b.lookup_kind("/link"), Some(OverlayEntryKind::File));
    assert_eq!(b.lookup_kind("/missing"), None);
    assert_eq!(b.lookup_kind("/../file"), None);
    assert_eq!(
        b.fast_nofollow_metadata("/file").map(|md| md.kind),
        Some(RootFsEntryKind::File)
    );
    assert_eq!(
        b.fast_nofollow_metadata("/dir").map(|md| md.kind),
        Some(RootFsEntryKind::Directory)
    );
    assert_eq!(
        b.fast_nofollow_metadata("/link"),
        None,
        "leaf symlinks must retain the exact readlink/lstat fallback"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn host_set_mode_roundtrips_via_xattr_even_when_inaccessible() {
    let (b, _scratch) = host_backend();
    b.create_file("/f").unwrap();
    // A mode with no owner-read would lock carrick out if applied
    // literally; the xattr must still report it faithfully.
    b.set_mode("/f", 0o041).unwrap();
    assert_eq!(b.metadata("/f").unwrap().mode, 0o041);
    b.set_mode("/f", 0).unwrap();
    assert_eq!(b.metadata("/f").unwrap().mode, 0);
    b.set_mode("/f", 0o755).unwrap();
    assert_eq!(b.metadata("/f").unwrap().mode, 0o755);
}

#[cfg(target_os = "macos")]
#[test]
fn host_guest_xattr_api_hides_all_internal_carrick_names() {
    let (b, _scratch) = host_backend();
    assert_eq!(b.list_xattr("/", true).unwrap(), Vec::<String>::new());
    b.set_file_contents("/plain", b"x".to_vec()).unwrap();
    assert_eq!(b.list_xattr("/plain", true).unwrap(), Vec::<String>::new());

    b.set_file_contents("/f", b"x".to_vec()).unwrap();
    b.set_mode("/f", 0o600).unwrap();
    b.set_owner(
        "/f",
        Some(carrick_abi::NsUid::new(123)),
        Some(carrick_abi::NsGid::new(456)),
    )
    .unwrap();

    for name in [
        CARRICK_MODE_XATTR_NAME,
        CARRICK_UID_XATTR_NAME,
        CARRICK_GID_XATTR_NAME,
        "user.carrick.future",
    ] {
        assert_eq!(
            b.get_xattr("/f", name, true),
            Err(carrick_abi::LINUX_ENODATA),
            "{name} must not be guest-readable",
        );
        assert_eq!(
            b.set_xattr("/f", name, b"guest", 0, true),
            Err(carrick_abi::LINUX_ENOTSUP),
            "{name} must not be guest-writable",
        );
    }

    b.set_xattr("/f", "user.visible", b"ok", 0, true).unwrap();
    let names = b.list_xattr("/f", true).unwrap();
    assert_eq!(names, vec!["user.visible".to_string()]);
}

#[cfg(target_os = "macos")]
#[test]
fn host_lpath_xattrs_do_not_follow_final_symlink() {
    let (b, _scratch) = host_backend();
    b.set_file_contents("/target", b"x".to_vec()).unwrap();
    b.symlink("target", "/link").unwrap();

    b.set_xattr("/target", "security.target", b"target", 0, false)
        .unwrap();
    b.set_xattr("/link", "security.link", b"link", 0, false)
        .unwrap();

    assert_eq!(
        b.get_xattr("/link", "security.link", false).unwrap(),
        b"link"
    );
    assert_eq!(
        b.get_xattr("/link", "security.target", false),
        Err(carrick_abi::LINUX_ENODATA)
    );
    assert_eq!(
        b.list_xattr("/link", false).unwrap(),
        vec!["security.link".to_string()]
    );
    assert_eq!(
        b.list_xattr("/link", true).unwrap(),
        vec!["security.target".to_string()]
    );
}

/// Cap-std enforces sandboxing at the syscall layer: trying to
/// reach outside the rooted dir via `..` or via a symlink that
/// points outside the scratch root must fail at open time, NOT
/// silently leak through. This is the sandboxing invariant the
/// task called out as load-bearing for the host backend.
#[cfg(target_os = "macos")]
#[test]
fn host_rejects_path_escape() {
    let outer = tempfile::TempDir::new().unwrap();
    // Create a victim file outside the scratch tree.
    let victim = outer.path().join("victim");
    std::fs::write(&victim, b"secret").unwrap();

    let scratch = outer.path().join("scratch");
    std::fs::create_dir(&scratch).unwrap();
    let b = HostFsBackend::from_path(&scratch).unwrap();
    // Try to escape via `..`. cap-std rejects this at the path-
    // walking layer, not via a Rust-level check, which is exactly
    // the secure-by-default guarantee we wanted.
    let result = b.set_file_contents("/../victim", b"pwned".to_vec());
    assert!(
        result.is_err(),
        "host backend must reject paths that escape its sandbox root"
    );

    // And via a symlink that points outside the scratch root: lay
    // down the symlink directly with std::os::unix::fs::symlink so
    // it pre-exists in the scratch tree, then try to write through
    // it. cap-std's open(2) must refuse to follow it past the
    // root.
    std::os::unix::fs::symlink(outer.path().join("victim"), scratch.join("escape")).unwrap();
    let result = b.set_file_contents("/escape", b"pwned".to_vec());
    assert!(
        result.is_err(),
        "host backend must reject writes through a symlink that escapes the sandbox"
    );
    // The victim file must be untouched.
    assert_eq!(std::fs::read(&victim).unwrap(), b"secret");
}

#[cfg(target_os = "macos")]
#[test]
fn host_resolve_following_enforces_symlink_hop_limit() {
    let scratch = tempfile::TempDir::new().unwrap();
    std::os::unix::fs::symlink("b", scratch.path().join("a")).unwrap();
    std::os::unix::fs::symlink("a", scratch.path().join("b")).unwrap();
    let b = HostFsBackend::from_path(scratch.path()).unwrap();

    assert_eq!(b.file_contents("/a"), None);
}

/// Build a minimal tar layer on disk and verify that
/// `HostFsBackend::extract_layers` streams it into the scratch Dir
/// so that subsequent `lookup` / `metadata` calls return correct
/// results — without ever seeding via `RootFs`.
#[cfg(target_os = "macos")]
#[test]
fn host_extract_layers_streams_into_scratch() {
    use std::io::Write as _;

    // Helper: write a tar archive to disk and return its path.
    fn write_layer(
        dir: &std::path::Path,
        name: &str,
        build: impl FnOnce(&mut tar::Builder<Vec<u8>>),
    ) -> std::path::PathBuf {
        let mut b = tar::Builder::new(Vec::new());
        build(&mut b);
        let bytes = b.into_inner().unwrap();
        let p = dir.join(name);
        std::fs::File::create(&p)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        p
    }

    let tmp = tempfile::TempDir::new().unwrap();
    let layer = write_layer(tmp.path(), "layer0.tar", |b| {
        // etc/ directory
        let mut h_dir = tar::Header::new_gnu();
        h_dir.set_entry_type(tar::EntryType::Directory);
        h_dir.set_mode(0o755);
        h_dir.set_size(0);
        b.append_data(&mut h_dir, "etc/", std::io::empty()).unwrap();
        // etc/motd file
        let data = b"hi\n";
        let mut h_file = tar::Header::new_gnu();
        h_file.set_entry_type(tar::EntryType::Regular);
        h_file.set_mode(0o644);
        h_file.set_size(data.len() as u64);
        b.append_data(&mut h_file, "etc/motd", &data[..]).unwrap();
    });

    let (mut backend, _scratch) = host_backend();
    let stats = backend.extract_layers(&[layer]).unwrap();

    // Stats sanity
    assert_eq!(stats.dirs, 1, "expected 1 directory");
    assert_eq!(stats.files, 1, "expected 1 file");

    // /etc must be a Dir
    assert!(
        matches!(backend.lookup("/etc"), Some(OverlayEntry::Dir)),
        "lookup('/etc') should be Dir, got {:?}",
        backend.lookup("/etc")
    );

    // /etc/motd must be a File with the right bytes
    assert!(
        matches!(backend.lookup("/etc/motd"), Some(OverlayEntry::File(ref b)) if b == b"hi\n"),
        "lookup('/etc/motd') should be File(b\"hi\\n\"), got {:?}",
        backend.lookup("/etc/motd")
    );

    // metadata must report File kind
    let meta = backend
        .metadata("/etc/motd")
        .expect("metadata('/etc/motd') must be Some");
    assert_eq!(
        meta.kind,
        RootFsEntryKind::File,
        "metadata kind should be File, got {:?}",
        meta.kind
    );
}

/// The guest's `open(O_CREAT, mode)` must land in ONE host `openat` that
/// carries the guest mode, with the umask-masked bits fixed up on the
/// held fd -- not a host create under the host umask followed by a
/// path re-walk in `set_mode` (two more opens per guest creat on the
/// `fsops` ubench). The mode the guest asked for is what stat reports,
/// whatever the host umask says.
#[cfg(target_os = "macos")]
#[test]
fn create_raw_fd_applies_the_guest_mode_on_the_held_fd() {
    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
    std::fs::create_dir(b.root_path.join("d")).unwrap();

    let host_mode = |name: &str| -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        let st = std::fs::symlink_metadata(b.root_path.join(name.trim_start_matches('/'))).unwrap();
        st.mode() & 0o7777
    };

    for mode in [0o644u32, 0o666, 0o777, 0o600, 0o755, 0o2664] {
        let name = format!("/d/m{mode:o}");
        let (fd, applied) = b
            .create_raw_fd(&name, mode, false)
            .served()
            .unwrap_or_else(|| panic!("create {name}"));
        assert!(
            applied,
            "{name}: an owner-representable mode is applied natively"
        );
        unsafe { libc::close(fd) };
        assert_eq!(
            host_mode(&name[1..]),
            mode,
            "{name}: exact guest mode on disk"
        );
        let md = b.metadata(&name).unwrap();
        assert_eq!(md.kind, RootFsEntryKind::File);
        assert_eq!(md.mode & 0o7777, mode, "{name}: exact guest mode reported");
    }

    // A mode the owner cannot hold natively (0444: carrick could not
    // reopen it for writing) is NOT applied by the create lane; the caller
    // still runs `set_mode`, which parks it in the xattr override.
    let (fd, applied) = b.create_raw_fd("/d/ro", 0o444, false).served().unwrap();
    assert!(!applied);
    unsafe { libc::close(fd) };
    b.set_mode("/d/ro", 0o444).unwrap();
    assert_eq!(b.metadata("/d/ro").unwrap().mode & 0o7777, 0o444);

    // A parent missing from the upper (present only in the lower, which
    // the dispatcher already proved) is materialised by the cap-std
    // fallback; that arm creates under the host umask, so it reports the
    // mode as NOT applied and the caller's `set_mode` still runs.
    let (fd, applied) = b.create_raw_fd("/nope/f", 0o644, false).served().unwrap();
    assert!(!applied);
    unsafe { libc::close(fd) };
    assert!(b.root_path.join("nope/f").exists());

    // A directory at the path is not a file the lane can hand out.
    assert!(b.create_raw_fd("/d", 0o644, false).served().is_none());

    // O_TRUNC on the create flags is honoured when the lane opens.
    let (fd, _) = b.create_raw_fd("/d/t", 0o644, true).served().unwrap();
    assert_eq!(unsafe { libc::write(fd, b"abc".as_ptr().cast(), 3) }, 3);
    unsafe { libc::close(fd) };
    assert_eq!(b.metadata("/d/t").unwrap().size, 3);
}

/// `lookup_kind_and_metadata` on a plain file or directory is served by
/// the stat cache -- one revalidating `fstatat` -- not by opening the
/// entry. The reported kind/mode/size must still be exact.
#[cfg(target_os = "macos")]
#[test]
fn lookup_kind_and_metadata_is_served_from_the_stat_cache() {
    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
    assert!(b.stat_cache_active());
    std::fs::create_dir(b.root_path.join("pkg")).unwrap();
    std::fs::write(b.root_path.join("pkg/f"), b"hello").unwrap();
    b.set_mode("/pkg/f", 0o640).unwrap();

    let (kind, md) = b.lookup_kind_and_metadata("/pkg/f");
    assert_eq!(kind, Some(OverlayEntryKind::File));
    let md = md.expect("metadata comes with the kind");
    assert_eq!(md.kind, RootFsEntryKind::File);
    assert_eq!(md.mode & 0o7777, 0o640);
    assert_eq!(md.size, 5);
    assert!(
        b.stat_cache.lock().contains_key(Path::new("pkg/f")),
        "the lookup must have gone through (and filled) the stat cache"
    );

    let (kind, md) = b.lookup_kind_and_metadata("/pkg");
    assert_eq!(kind, Some(OverlayEntryKind::Dir));
    let md = md.unwrap();
    assert_eq!(md.kind, RootFsEntryKind::Directory);
    assert_eq!(md.size, 0);

    // The revalidating fstatat sees a change made behind the cache.
    std::fs::write(b.root_path.join("pkg/f"), b"hello, world").unwrap();
    let (_, md) = b.lookup_kind_and_metadata("/pkg/f");
    assert_eq!(md.unwrap().size, 12);

    // Deleted behind the cache: absent, not a stale hit.
    std::fs::remove_file(b.root_path.join("pkg/f")).unwrap();
    assert_eq!(b.lookup_kind_and_metadata("/pkg/f"), (None, None));
}

/// While the root markers prove the tree plain, a stat-cache fill is the
/// leaf `fstatat` alone: the inode IS the guest answer and no xattr pass
/// runs (a mode xattr planted without the marker is therefore invisible —
/// the marker, stamped by every writer before its first xattr, is the
/// authority). The first marker stamp flips the lane and the xattr pass
/// is honoured again, including for entries cached under the plain
/// reading.
#[cfg(target_os = "macos")]
#[test]
fn plain_tree_stat_fill_is_the_inode_alone() {
    use std::os::fd::AsRawFd;
    let scratch_root = tempfile::TempDir::new().unwrap();
    let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
    assert!(b.stat_cache_active());
    assert!(b.serves_plain_metadata(), "fresh scratch is plain");
    std::fs::create_dir(b.root_path.join("pkg")).unwrap();
    std::fs::write(b.root_path.join("pkg/f"), b"hello").unwrap();
    let on_disk = std::fs::symlink_metadata(b.root_path.join("pkg/f")).unwrap();
    use std::os::unix::fs::MetadataExt as _;
    let on_disk_mode = on_disk.mode() & 0o7777;
    assert_ne!(on_disk_mode, 0o400);

    // Plant an override xattr WITHOUT stamping the root marker.
    {
        let f = std::fs::File::open(b.root_path.join("pkg/f")).unwrap();
        fset_u32_xattr(None, f.as_raw_fd(), CARRICK_MODE_XATTR, 0o400);
    }
    let real = b.stat_cache_get_or_fill(Path::new("pkg/f")).unwrap();
    assert_eq!(real.mode, on_disk_mode, "plain fill trusts the inode");
    assert_eq!(real.uid, NsUid::ROOT);
    assert_eq!(real.kind, RootFsEntryKind::File);
    let (_, md) = b.lookup_kind_and_metadata("/pkg/f");
    assert_eq!(md.unwrap().mode & 0o7777, on_disk_mode);

    // The first metadata writer stamps the marker before its xattr; the
    // planted override is now honoured, even for the cached entry.
    std::fs::write(b.root_path.join("pkg/g"), b"x").unwrap();
    b.set_owner("/pkg/g", Some(NsUid::new(7)), None).unwrap();
    assert!(!b.serves_plain_metadata());
    // A ctime bump makes the cached plain entry revalidate stale.
    std::fs::write(b.root_path.join("pkg/f"), b"hello!").unwrap();
    let real = b.stat_cache_get_or_fill(Path::new("pkg/f")).unwrap();
    assert_eq!(real.mode, 0o400, "marked tree honours the override");
    let g = b.stat_cache_get_or_fill(Path::new("pkg/g")).unwrap();
    assert_eq!(g.uid, NsUid::new(7));
}

/// Per-directory marker tracking must survive `rename`/`link`: a socket
/// marker node moved or linked into a directory that never saw
/// `create_socket` must make that directory interference-tracked, so the
/// trusted dirent stream refuses it and the layered path classifies the
/// entry from its xattrs (guest-visible `d_type`/`lstat` stay `S_IFSOCK`,
/// verified against the Docker oracle on 2026-09-12). Without the stamp the
/// stream would report the moved marker as a regular file.
#[cfg(target_os = "macos")]
#[test]
fn moved_marker_node_keeps_the_destination_directory_interference_tracked() {
    let (backend, scratch) = host_backend();
    backend.make_dir("/a").unwrap();
    backend.make_dir("/b").unwrap();
    backend.make_dir("/c").unwrap();
    backend.create_socket("/a/sock", 0o600).unwrap();
    assert!(backend.dir_has_overlay_interference("/a"));
    assert!(!backend.dir_has_overlay_interference("/b"));
    assert!(!backend.dir_has_overlay_interference("/c"));

    assert!(
        backend
            .rename_overlay_entry("/a/sock", "/b/sock")
            .unwrap()
            .source_was_owned()
    );
    assert!(
        backend.dir_has_overlay_interference("/b"),
        "rename must stamp the destination directory"
    );
    backend.hard_link("/b/sock", "/c/sock2").unwrap();
    assert!(
        backend.dir_has_overlay_interference("/c"),
        "hard link must stamp the destination directory"
    );
    // Durable: a sibling backend on the same scratch reads the stamps.
    let reattached = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
    assert!(reattached.dir_has_overlay_interference("/b"));
    assert!(reattached.dir_has_overlay_interference("/c"));
}

/// `chmod` on a socket marker node must win over the mode xattr the node
/// was created with. The `set_mode` fast path ("on-disk mode already equals
/// the requested owner-rwx mode, so nothing to write") is only sound when
/// NO entry under the root carries a guest mode xattr — the same predicate
/// as `serves_plain_metadata`. Marker nodes carry one under the
/// marker-nodes root flag, not the metadata flag, so guarding the fast path
/// on the metadata flag alone left the bind-time mode in place: the
/// `bindunixnode` probe read `chmod_bits_600=false` where main and the
/// Docker oracle read `true` (2026-09-12).
#[cfg(target_os = "macos")]
#[test]
fn chmod_on_a_socket_marker_node_replaces_its_creation_mode() {
    let (backend, scratch) = host_backend();
    backend.create_socket("/sock", 0o755).unwrap();
    let before = backend.metadata("/sock").unwrap();
    assert_eq!(before.kind, RootFsEntryKind::Socket);
    assert_eq!(before.mode & 0o7777, 0o755);

    backend.set_mode("/sock", 0o600).unwrap();
    let after = backend.metadata("/sock").unwrap();
    assert_eq!(
        after.kind,
        RootFsEntryKind::Socket,
        "chmod must keep S_IFSOCK"
    );
    assert_eq!(
        after.mode & 0o7777,
        0o600,
        "chmod must replace the bind-time mode"
    );

    // Durable: a reattached backend reads the new mode, not the xattr.
    let reattached = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
    let durable = reattached.metadata("/sock").unwrap();
    assert_eq!(durable.kind, RootFsEntryKind::Socket);
    assert_eq!(durable.mode & 0o7777, 0o600);
}

/// The trusted dirent stream must enumerate through its OWN open-file
/// description. Round 2 of hostfs-opens made `open_trusted_dir_fd` answer a
/// cache hit with `F_DUPFD`, and the stream reader then `dup`ed that
/// again and `rewinddir`ed: every listing of one directory shared ONE seek
/// offset, so two guest processes listing `lib-dynload` at the same time each
/// saw a subset (`ModuleNotFoundError: No module named '_struct'` in the
/// multiprocessing spawn tests, 2 of 15 runs on the hostfs binaries, 0 of 12
/// before, 2026-09-13). Deterministic witness: enumerating through fd A must
/// leave a sibling cache-hit fd B's offset untouched.
#[cfg(target_os = "macos")]
#[test]
fn trusted_dirent_stream_owns_its_seek_offset() {
    use std::os::fd::AsRawFd;
    let (b, _scratch) = host_backend();
    b.make_dir("/d").unwrap();
    for i in 0..300 {
        b.create_file(&format!("/d/entry-{i:04}")).unwrap();
    }
    let a = b.open_trusted_dir_fd("/d").expect("trusted dirfd");
    let sibling = b
        .open_trusted_dir_fd("/d")
        .expect("trusted dirfd (cache hit)");
    let listed = read_plain_host_dir_entries(a.as_raw_fd(), "/d").expect("trusted stream");
    assert_eq!(listed.len(), 300);
    let sibling_offset = unsafe { libc::lseek(sibling.as_raw_fd(), 0, libc::SEEK_CUR) };
    assert_eq!(
        sibling_offset, 0,
        "enumerating through one trusted dirfd moved a sibling's shared offset"
    );
    // And the symptom itself: concurrent listings of one directory are each
    // complete.
    let backend = std::sync::Arc::new(b);
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let backend = std::sync::Arc::clone(&backend);
            std::thread::spawn(move || {
                for _ in 0..50 {
                    let rows = backend.stream_dirents("/d").expect("stream");
                    assert_eq!(rows.len(), 300, "a concurrent listing lost entries");
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

mod serial_host {
    use super::*;

    /// Failure-message bound only: a queued 26k-entry reclaim completes in
    /// well under a second on an idle host. The verdict is the worker's
    /// completion event, never elapsed time.
    const CLEANUP_RECEIPT_FAILURE_BOUND: std::time::Duration = std::time::Duration::from_secs(300);

    /// Wait for the worker's completion event for exactly one queued reclaim.
    /// These tests live in `serial_host` because the cleanup worker and its
    /// bounded queue are process-global: concurrently running tests would
    /// saturate the queue (an unqueued retirement is, by design, left to the
    /// next startup sweep) and queue this test's tree behind theirs.
    fn await_reclaim(receipt: ScratchCleanupReceipt) -> ScratchCleanupCompletion {
        match receipt {
            ScratchCleanupReceipt::Queued(done) => done
                .recv_timeout(CLEANUP_RECEIPT_FAILURE_BOUND)
                .unwrap_or_else(|error| {
                    panic!("cleanup worker produced no completion event: {error:?}")
                }),
            ScratchCleanupReceipt::NotQueued(path) => {
                panic!("retired tree {path:?} was not queued for in-process cleanup")
            }
        }
    }

    fn seed_tree(root: &std::path::Path, prefix: &str) {
        std::fs::create_dir(root).expect("create tree");
        for index in 0..26_000 {
            std::fs::write(root.join(format!("{prefix}-{index}")), b"")
                .expect("seed representative OCI entry");
        }
    }

    fn assert_retired_off_thread(
        completion: &ScratchCleanupCompletion,
        scratch_root: &std::path::Path,
    ) {
        assert_eq!(
            completion.retired.parent(),
            Some(scratch_root.join(SCRATCH_TRASH_DIRECTORY).as_path()),
            "the live name must be retired by rename into the trash namespace"
        );
        assert!(
            completion
                .retired
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(SCRATCH_TRASH_PREFIX)),
            "retired name must carry the trash prefix: {:?}",
            completion.retired
        );
        assert_ne!(
            completion.worker,
            std::thread::current().id(),
            "the recursive delete must not run on the caller's thread"
        );
        assert!(
            !completion.retired.exists(),
            "the in-process cleanup worker did not reclaim the retired tree"
        );
    }

    /// Regression for the measured 26k-entry OCI upper teardown: the exit
    /// owner retires the live name by rename and hands the recursive delete
    /// to the cleanup worker.
    #[test]
    fn hostfs_teardown_retires_large_tree_before_recursive_cleanup() {
        let parent = tempfile::TempDir::new().expect("teardown test parent");
        let victim = parent.path().join("run-scratch");
        seed_tree(&victim, "entry");
        std::fs::write(victim.join(".carrick.lock"), b"").expect("seed lock");

        let mut receipts = defer_remove_tree(victim.clone()).into_vec();

        assert!(
            !victim.exists(),
            "the retired live scratch name must disappear"
        );
        assert_eq!(receipts.len(), 1, "exactly one retired tree is queued");
        let completion = await_reclaim(receipts.remove(0));
        assert_retired_off_thread(&completion, parent.path());
    }

    #[test]
    fn startup_sweep_enqueues_partially_cleaned_trash_without_blocking() {
        let root = tempfile::TempDir::new().expect("sweep test root");
        let retired = root.path().join(".carrick-trash-dead-carrier");
        seed_tree(&retired, "remaining-entry");

        let mut receipts = sweep_orphans(root.path()).into_vec();

        assert!(
            !retired.exists(),
            "startup trash must leave the scan root by rename"
        );
        assert_eq!(receipts.len(), 1, "exactly one retired tree is queued");
        let completion = await_reclaim(receipts.remove(0));
        assert_retired_off_thread(&completion, root.path());
    }

    #[test]
    fn startup_sweep_retires_unlocked_orphan_before_cleanup() {
        let root = tempfile::TempDir::new().expect("sweep test root");
        let orphan = root.path().join("crashed-run");
        seed_tree(&orphan, "remaining-entry");
        std::fs::write(orphan.join(".carrick.lock"), b"").expect("seed orphan lock");

        let mut receipts = sweep_orphans(root.path()).into_vec();

        assert!(
            !orphan.exists(),
            "unlocked orphan must leave the live namespace"
        );
        assert_eq!(receipts.len(), 1, "exactly one retired tree is queued");
        let completion = await_reclaim(receipts.remove(0));
        assert_retired_off_thread(&completion, root.path());
    }

    #[cfg(test)]
    #[test]
    fn cohort_generation_words_survive_host_fork() {
        let cohort = crate::fs_resolve_cache::FsCacheCoherence::default();
        let before = cohort.current_generation();
        let local = cohort.local_path_bump_count();
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            cohort.bump_generation();
            cohort.bump_dir_generation();
            cohort.bump_marker_generation();
            cohort.bump_meta_generation();
            unsafe {
                libc::close(fds[0]);
                libc::write(fds[1], [1u8].as_ptr().cast(), 1);
                libc::_exit(0);
            }
        }
        unsafe {
            libc::close(fds[1]);
        }
        let mut ready = libc::pollfd {
            fd: fds[0],
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut ready, 1, 5000) };
        if rc != 1 {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        unsafe {
            libc::close(fds[0]);
        }
        assert_eq!(rc, 1, "child generation publication must finish");
        assert_eq!(status, 0);
        assert_eq!(cohort.current_generation(), before + 1);
        assert_eq!(cohort.current_dir_generation(), 2);
        assert_eq!(cohort.current_marker_generation(), 2);
        assert_eq!(cohort.current_meta_generation(), 2);
        assert_eq!(
            cohort.local_path_bump_count(),
            local,
            "local count is fork-private"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn marker_nodes_flip_dir_overlay_interference() {
        let (b, scratch) = host_backend();
        b.make_dir("/walk").unwrap();
        b.make_dir("/elsewhere").unwrap();
        b.make_dir("/later").unwrap();
        // Fresh scratch: nothing can make a raw stream lie (a real FIFO has
        // a faithful DT_FIFO, so it is NOT interference).
        assert!(!b.dir_has_overlay_interference("/walk"));
        b.create_fifo("/walk/pipe", 0o644).unwrap();
        assert!(!b.dir_has_overlay_interference("/walk"));
        // A socket MARKER node (regular file whose guest type lives in an
        // xattr) must disable streaming for that directory, durably.
        b.create_socket("/walk/sock", 0o755).unwrap();
        assert!(b.dir_has_overlay_interference("/walk"));
        assert!(!b.dir_has_overlay_interference("/elsewhere"));
        reset_host_xattr_read_count();
        assert!(!b.dir_has_overlay_interference("/elsewhere"));
        assert_eq!(
            host_xattr_read_count(),
            0,
            "a marker-free directory must retain its generation-bound negative proof"
        );
        assert!(!b.dir_has_overlay_interference("/later"));
        b.create_socket("/later/sock", 0o755).unwrap();
        assert!(
            b.dir_has_overlay_interference("/later"),
            "a marker write must invalidate the cached negative proof"
        );
        // ... including for a SIBLING backend on the same scratch (the
        // fork-coherence property: the truth is the directory xattr, not the
        // in-process bool).
        let reattached = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
        assert!(reattached.dir_has_overlay_interference("/walk"));
        assert!(!reattached.dir_has_overlay_interference("/elsewhere"));
    }

    /// Once the caller has proved that a directory contains no marker nodes, the
    /// trusted stream must not repeat that xattr proof while enumerating it. This
    /// is a per-directory hot path: pathlib-style walks open and drain tens of
    /// thousands of directories, so one redundant `fgetxattr` per stream is a
    /// correctness-level amplification rather than bookkeeping noise.
    #[cfg(target_os = "macos")]
    #[test]
    fn trusted_plain_dirent_stream_does_not_repeat_marker_xattr_probe() {
        let (backend, _scratch) = host_backend();
        backend.make_dir("/plain").unwrap();
        backend.create_file("/plain/entry").unwrap();

        // Warm the fork-coherent root marker proof used by stream_dirents itself;
        // the measured interval begins after the caller has established that this
        // directory is safe for raw streaming.
        assert!(!backend.dir_has_overlay_interference("/plain"));
        reset_host_xattr_read_count();

        let rows = backend.stream_dirents("/plain").expect("trusted stream");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            host_xattr_read_count(),
            0,
            "trusted plain stream repeated the already-proved marker xattr read"
        );
    }

    /// Answering "does the upper shadow this lower entry?" from the upper's
    /// own child-name set (one directory read) instead of one full path
    /// lookup per lower entry must be EXACT: every way the sparse upper can
    /// contribute to a lower-backed directory has to be reflected.
    ///
    /// Red-first shape: replace the `upper_names.contains(..)` test in
    /// [`layered_directory_entries`] with `false` and the SHADOW case below
    /// reports `a` twice; drop the `deleted` test and the WHITEOUT case keeps
    /// listing `b`. The EMPTY SHELL case is the one that made the cheaper
    /// whole-directory proof (`fast_nofollow_absent`) useless on the hot
    /// image directories: the upper holds the directory with no children at
    /// all, so a proof keyed on the directory's absence never fires there.
    #[cfg(target_os = "macos")]
    #[test]
    fn layered_listing_reflects_every_upper_contribution_to_a_lower_directory() {
        // name:kind, so a SHADOWED entry is caught by the type the merge
        // publishes (getdents64's `d_type`), not merely by the name set — the
        // upper and the lower can hold the same name with different types.
        fn names(upper: &HostFsBackend, lower: &RootFs, dir: &str) -> Vec<String> {
            let entries = layered_directory_entries(upper, Some(lower), dir).unwrap();
            if let Some(stream) = try_layered_stream_dirents(upper, Some(lower), dir) {
                let project = |rows: &[RootFsDirEntry]| {
                    let mut projected: Vec<_> = rows
                        .iter()
                        .map(|row| format!("{}:{:?}:{}", row.name, row.metadata.kind, row.ino))
                        .collect();
                    projected.sort();
                    projected
                };
                assert_eq!(project(&stream), project(&entries));
            }
            let mut names: Vec<String> = entries
                .into_iter()
                .map(|entry| format!("{}:{:?}", entry.name, entry.metadata.kind))
                .collect();
            names.sort();
            names
        }

        let lower_dir = tempfile::TempDir::new().unwrap();
        {
            let lower_backend = HostFsBackend::from_path(lower_dir.path()).unwrap();
            lower_backend.make_dir("/img").unwrap();
            lower_backend.create_file("/img/a").unwrap();
            lower_backend.create_file("/img/b").unwrap();
            lower_backend.create_file("/img/.carrick-lnkown.a").unwrap();
        }
        let lower = RootFs::from_immutable_host_dir(lower_dir.path()).unwrap();

        let (mut upper, _scratch) = host_backend();
        upper.enable_sparse_upper_fast_miss();

        // Upper holds nothing at /img: the short-circuit serves the lower's
        // listing, still hiding carrick's own sidecar names.
        assert!(upper.fast_nofollow_absent("/img"));
        assert_eq!(names(&upper, &lower, "/img"), vec!["a:File", "b:File"]);

        // EMPTY SHELL: the sparse upper materializes /img as an ancestor with
        // no children of its own. The whole-directory absence proof is now
        // dead (`fast_nofollow_absent` is false) but the listing is still
        // exactly the lower's — this is the shape the hot image directories
        // are actually in during a python spawn.
        upper.make_dir("/img").unwrap();
        assert!(try_layered_stream_dirents(&upper, Some(&lower), "/img").is_some());
        assert!(!upper.fast_nofollow_absent("/img"));
        assert_eq!(names(&upper, &lower, "/img"), vec!["a:File", "b:File"]);

        // ADDITION: a guest create under /img makes the upper a contributor;
        // its child must appear exactly once.
        upper.create_file("/img/c").unwrap();
        assert_eq!(
            names(&upper, &lower, "/img"),
            vec!["a:File", "b:File", "c:File"]
        );

        // SHADOW: an upper entry with a lower entry's name is listed ONCE and
        // with the UPPER's type. `a` is a file in the lower and a directory in
        // the upper, so a merge that failed to drop the lower copy would both
        // duplicate the name and report the wrong `d_type` for it.
        upper.make_dir("/img/a").unwrap();
        assert_eq!(
            names(&upper, &lower, "/img"),
            vec!["a:Directory", "b:File", "c:File"]
        );

        // WHITEOUT: a tombstone hides the lower's entry. A published whiteout
        // also disarms the upper's authoritative-miss proof globally, so no
        // OTHER directory can be short-circuited past this deletion either.
        upper.mark_deleted("/img/b").unwrap();
        assert_eq!(names(&upper, &lower, "/img"), vec!["a:Directory", "c:File"]);
        assert!(
            !upper.fast_nofollow_absent("/never-existed"),
            "a published whiteout must disarm the upper's authoritative miss"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_open_trusted_dir_fd_reuses_cached_dir_fd() {
        let (b, _scratch) = host_backend();
        b.make_dir("/cached_dir").unwrap();
        b.make_dir("/cached_dir/sub").unwrap();

        // Prime the directory in dir_cache
        let first = b.open_trusted_dir_fd("/cached_dir");
        assert!(first.is_some());

        reset_test_host_openat_count();

        // Opening the same trusted directory again should reuse the dir_cache (0 host openat)
        let second = b.open_trusted_dir_fd("/cached_dir");
        assert!(second.is_some());
        let opens = test_host_openat_count();
        assert_eq!(
            opens, 0,
            "repeated open_trusted_dir_fd of cached directory should issue 0 host openat (got {opens})"
        );

        // Opening sub-directory reuses the parent dirfd (at most 1 host openat for the leaf)
        reset_test_host_openat_count();
        let sub = b.open_trusted_dir_fd("/cached_dir/sub");
        assert!(sub.is_some());
        let sub_opens = test_host_openat_count();
        assert!(
            sub_opens <= 1,
            "open_trusted_dir_fd of sub directory should issue <= 1 host openat (got {sub_opens})"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn sparse_upper_fast_absence_disarms_before_a_symlink_is_visible() {
        let (mut b, _scratch) = host_backend();
        b.enable_sparse_upper_fast_miss();

        assert!(b.fast_nofollow_absent("/missing"));
        b.make_dir("/target").unwrap();
        b.create_file("/target/file").unwrap();
        b.symlink("target", "/alias").unwrap();

        assert!(
            !b.fast_nofollow_absent("/alias/file"),
            "a durable symlink marker must disarm authoritative upper misses"
        );
        assert_eq!(
            b.lookup_kind("/alias/file"),
            Some(OverlayEntryKind::File),
            "the conservative fallback must still follow the upper symlink"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_backend_reexec_authority_preserves_sparse_upper_fast_miss() {
        let scratch = tempfile::tempdir().unwrap();
        let mut backend = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
        backend.enable_sparse_upper_fast_miss();
        let authority = backend.native_reexec_authority().unwrap();
        assert!(authority.sparse_upper_fast_miss);

        let resumed = HostFsBackend::attach_for_reexec(&authority).unwrap();
        assert!(resumed.fast_nofollow_absent("/lower-only"));
    }

    /// A directory is resolved ONCE and then reused: the whole point of the
    /// kernel directory cache. Repeated `dir_fd_for` on the same directory must
    /// hand back the same host fd, and a nested directory must be reachable
    /// through it.
    #[cfg(target_os = "macos")]
    #[test]
    fn dir_cache_resolves_a_directory_once_and_reuses_it() {
        use std::os::fd::AsRawFd;

        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        std::fs::create_dir(b.root_path.join("pkg")).unwrap();
        std::fs::create_dir(b.root_path.join("pkg/inner")).unwrap();

        let first = b.dir_fd_for(Path::new("pkg")).expect("pkg resolves");
        let again = b.dir_fd_for(Path::new("pkg")).expect("pkg resolves again");
        assert_eq!(
            first.as_raw_fd(),
            again.as_raw_fd(),
            "a repeat resolution must reuse the cached dirfd, not open a second"
        );

        let inner = b
            .dir_fd_for(Path::new("pkg/inner"))
            .expect("nested dir resolves");
        assert_ne!(inner.as_raw_fd(), first.as_raw_fd());
        // Descending stored both levels, so the parent is still the same fd.
        assert_eq!(
            b.dir_fd_for(Path::new("pkg")).unwrap().as_raw_fd(),
            first.as_raw_fd()
        );
    }

    /// The load-bearing property that makes the cache viable on a build:
    /// creating and unlinking FILES must not invalidate a directory's fd.
    ///
    /// A single generation counter shared with the path-resolution cache would
    /// fail this — `go build` creates thousands of files, every one of which
    /// bumps that counter, so the dirfds would be flushed continuously and the
    /// walk they replace would be repaid on every call.
    #[cfg(target_os = "macos")]
    #[test]
    fn dir_cache_survives_a_file_create_and_unlink_storm() {
        use std::os::fd::AsRawFd;

        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        std::fs::create_dir(b.root_path.join("pkg")).unwrap();
        let before = b.dir_fd_for(Path::new("pkg")).unwrap().as_raw_fd();

        for index in 0..64 {
            b.create_file(&format!("/pkg/f{index}")).unwrap();
            assert!(b.remove_entry(&format!("/pkg/f{index}")));
        }

        assert_eq!(
            b.dir_fd_for(Path::new("pkg")).unwrap().as_raw_fd(),
            before,
            "file churn must not invalidate the directory cache"
        );
    }

    /// A FILE rename changes exactly two names, never which inode an existing
    /// directory path names, so it must keep every cached dirfd (in this and
    /// every other process) — the `create + rename over` atomic-write idiom
    /// runs once per file written by go/cpython/node builds. Directory and
    /// symlink renames still invalidate: the cache holds real directories and
    /// the symlink hops it resolved under the link's own path.
    ///
    /// Red-first receipt: before the kind gate, every rename bumped the shared
    /// directory generation and its parents' generations; the three file
    /// renames below then measured 11 path-walk opens instead of 0.
    #[cfg(target_os = "macos")]
    #[test]
    fn file_rename_keeps_dir_cache_but_dir_and_symlink_renames_invalidate() {
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        for dir in ["/a", "/a/b", "/a/b/c", "/a/b/d", "/a/b/moved"] {
            b.make_dir(dir).unwrap();
        }
        b.set_file_contents("/a/b/c/f", b"x".to_vec()).unwrap();
        b.set_file_contents("/a/b/c/over", b"y".to_vec()).unwrap();
        b.symlink("c", "/a/b/link").unwrap();
        b.dir_fd_for(Path::new("a/b/c")).unwrap();
        b.dir_fd_for(Path::new("a/b/d")).unwrap();

        let generation = b.coherence.current_dir_generation();
        b.reset_path_walk_host_opens();
        // Same directory, onto a fresh name.
        assert!(matches!(
            b.rename_overlay_entry("/a/b/c/f", "/a/b/c/g"),
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed)
        ));
        // Same directory, replacing an existing regular file.
        assert!(matches!(
            b.rename_overlay_entry("/a/b/c/g", "/a/b/c/over"),
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed)
        ));
        // Across directories.
        assert!(matches!(
            b.rename_overlay_entry("/a/b/c/over", "/a/b/d/over"),
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed)
        ));
        b.dir_fd_for(Path::new("a/b/c")).unwrap();
        b.dir_fd_for(Path::new("a/b/d")).unwrap();
        assert_eq!(
            b.path_walk_host_opens(),
            0,
            "a file rename must not force a directory re-walk"
        );
        assert_eq!(
            b.coherence.current_dir_generation(),
            generation,
            "a file rename must not flush every process's directory cache"
        );
        // The move really happened (both physical names).
        assert!(!b.root_path.join("a/b/c/f").exists());
        assert!(!b.root_path.join("a/b/c/over").exists());
        assert_eq!(std::fs::read(b.root_path.join("a/b/d/over")).unwrap(), b"x");

        // A symlink rename re-points the link's path: it must invalidate.
        assert!(matches!(
            b.rename_overlay_entry("/a/b/link", "/a/b/link2"),
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed)
        ));
        assert_ne!(b.coherence.current_dir_generation(), generation);

        // A directory rename must invalidate, and the next walk re-opens.
        let generation = b.coherence.current_dir_generation();
        b.dir_fd_for(Path::new("a/b/d")).unwrap();
        assert!(matches!(
            b.rename_overlay_entry("/a/b/d", "/a/b/moved/d"),
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed)
        ));
        assert_ne!(b.coherence.current_dir_generation(), generation);
        b.reset_path_walk_host_opens();
        b.dir_fd_for(Path::new("a/b/c")).unwrap();
        assert!(
            b.path_walk_host_opens() > 0,
            "positive control: a directory rename must be seen by the walk counter"
        );
    }

    /// Ordinary file rename and unlink change leaf names, not the directory
    /// topology. A cached lexicographic successor makes an unnecessary subtree
    /// range walk visible even when no key is actually removed.
    #[cfg(target_os = "macos")]
    #[test]
    fn file_rename_and_unlink_do_not_scan_directory_cache() {
        let scratch = tempfile::TempDir::new().unwrap();
        let backend = HostFsBackend::new_in(scratch.path()).unwrap();
        backend.make_dir("/work").unwrap();
        backend.make_dir("/work/zz_successor").unwrap();
        backend.dir_fd_for(Path::new("work/zz_successor")).unwrap();
        backend.create_file("/work/a").unwrap();

        backend.reset_cache_eviction_visited_keys();
        assert!(matches!(
            backend.rename_overlay_entry("/work/a", "/work/b"),
            Ok(crate::fs_backend::OverlayRenameOutcome::Renamed)
        ));
        assert_eq!(
            backend.cache_eviction_visited_keys(),
            0,
            "regular-file rename must not walk cached directories"
        );

        let parent = backend.dir_fd_for(Path::new("work")).unwrap();
        let leaf = std::ffi::CString::new("b").unwrap();
        let rel = crate::fs_backend::NormalizedRelPath::from_normalized_str("/work/b");
        backend.reset_cache_eviction_visited_keys();
        assert!(
            backend
                .remove_entry_at(Some(&parent), Some(&leaf), &rel, false, false)
                .unwrap()
        );
        assert_eq!(
            backend.cache_eviction_visited_keys(),
            0,
            "regular-file unlink must not walk cached directories"
        );
        assert!(!scratch.path().join("work/b").exists());

        backend.symlink("zz_successor", "/work/alias").unwrap();
        backend.dir_fd_for(Path::new("work/alias")).unwrap();
        assert!(
            backend
                .dir_cache
                .lock()
                .contains_key(Path::new("work/alias"))
        );
        let alias = std::ffi::CString::new("alias").unwrap();
        let alias_rel = crate::fs_backend::NormalizedRelPath::from_normalized_str("/work/alias");
        assert!(
            backend
                .remove_entry_at(Some(&parent), Some(&alias), &alias_rel, false, true)
                .unwrap()
        );
        assert!(
            !backend
                .dir_cache
                .lock()
                .contains_key(Path::new("work/alias")),
            "symlink unlink must invalidate cached resolution through that name"
        );
    }

    /// THE MEASURED INVARIANT: on a warm `dir_cache`, one guest-level
    /// `mkdirat` / `unlinkat` / `openat` under an already-resolved parent costs
    /// at most 2 host `openat` calls spent walking the path — and in practice
    /// zero, because `namei_leaf`'s `dir_fd_for(parent)` hits the cache.
    ///
    /// This is the cpython-tarfile amplification expressed as an assertion.
    /// Before the per-subtree eviction landed, `remove_entry` on a directory
    /// called `bump_dir_generation()` + `drop_dir_cache()`, which invalidated
    /// EVERY cached dirfd in every process; the next operation therefore
    /// re-walked its whole path from the sandbox root. Measured red-first
    /// against that behaviour this test reports 60 walk opens for the 20
    /// operations below (3 per op, one per component of `pkg/a/b`); with the
    /// per-subtree eviction it reports 0.
    #[cfg(target_os = "macos")]
    #[test]
    fn warm_dir_cache_bounds_path_walk_opens_per_guest_op() {
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        b.make_dir("/pkg").unwrap();
        b.make_dir("/pkg/a").unwrap();
        b.make_dir("/pkg/a/b").unwrap();

        // Warm the cache the way a real workload does: resolve the parent once.
        b.dir_fd_for(Path::new("pkg/a/b")).unwrap();

        // extractall/rmtree shape: create a child directory, create a file in
        // it, remove both, repeat. Every one of these is a guest syscall whose
        // host cost must not grow with the depth of the path.
        const CYCLES: u64 = 5;
        b.reset_path_walk_host_opens();
        for i in 0..CYCLES {
            let dir = format!("/pkg/a/b/d{i}");
            let file = format!("{dir}/f");
            b.make_dir(&dir).unwrap();
            b.create_file(&file).unwrap();
            assert!(b.remove_entry(&file));
            assert!(b.remove_entry(&dir));
        }
        let ops = CYCLES * 4;
        let walked = b.path_walk_host_opens();
        // The bar in the brief is <=2 host opens per warm guest op; the shape
        // actually achieved is 0 for the whole loop, so assert the strong form.
        // Red-first receipt: with the pre-fix `bump_dir_generation()` +
        // `drop_dir_cache()` on directory removal this same assertion measures
        // 12 (each of the 5 rmdirs invalidates the whole cache and the next
        // operations re-walk `pkg`, `a`, `b`).
        assert!(
            walked <= 2,
            "a warm dir_cache must cost no host path-walk opens; measured \
         {walked} walk opens across {ops} warm guest operations"
        );
    }

    /// Running 1,000 warm operations under a 4-deep directory tree must
    /// bound host path-walk opens to <= 1 per operation and ensure cache eviction
    /// visits <= (evicted entries + log n) keys per eviction (ordered BTreeMap range
    /// removal instead of O(cache) linear scans and re-stamping).
    #[cfg(target_os = "macos")]
    #[test]
    fn warm_dir_cache_1000_ops_under_4_deep_tree_bounds_opens_and_eviction_visits() {
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        b.make_dir("/l1").unwrap();
        b.make_dir("/l1/l2").unwrap();
        b.make_dir("/l1/l2/l3").unwrap();
        b.make_dir("/l1/l2/l3/l4").unwrap();

        // Populate sibling directories so cache size n is non-trivial (> 60 entries).
        for s in 0..64 {
            let sib = format!("/l1/l2/l3/sib{s}");
            b.make_dir(&sib).unwrap();
            b.dir_fd_for(Path::new(sib.trim_start_matches('/')))
                .unwrap();
        }

        // Warm the parent directory of our target workload.
        b.dir_fd_for(Path::new("l1/l2/l3/l4")).unwrap();

        let n = b.dir_cache.lock().len() as u64;
        let log_n = (64 - n.leading_zeros()).max(1) as u64;

        b.reset_path_walk_host_opens();
        b.reset_cache_eviction_visited_keys();

        // 250 cycles of (mkdir, create_file, remove_file, rmdir) = 1,000 warm operations.
        const CYCLES: u64 = 250;
        for i in 0..CYCLES {
            let dir = format!("/l1/l2/l3/l4/d{i}");
            let file = format!("{dir}/f");
            b.make_dir(&dir).unwrap();
            b.create_file(&file).unwrap();
            assert!(b.remove_entry(&file));
            assert!(b.remove_entry(&dir));
        }

        let total_ops = CYCLES * 4;
        let walked_opens = b.path_walk_host_opens();
        assert!(
            walked_opens <= total_ops,
            "expected <= 1 host open per operation on warm cache; got {walked_opens} for {total_ops} ops"
        );

        let visited_keys = b.cache_eviction_visited_keys();
        // Each of the 250 cycles does 2 removals (file + dir).
        // For each eviction, range scan visits at most (evicted + 1) keys <= (evicted + log n).
        let total_evictions = CYCLES * 2;
        let max_expected_visits = total_evictions * (1 + log_n);
        assert!(
            visited_keys <= max_expected_visits,
            "eviction visits {visited_keys} exceeded bound {max_expected_visits} for {total_evictions} evictions (n={n}, log_n={log_n})"
        );
    }

    /// Deleting a leaf directory (e.g. during `rmtree`) must NOT invalidate
    /// parent or ancestor directory file descriptors. Only the deleted subtree
    /// is evicted.
    #[cfg(target_os = "macos")]
    #[test]
    fn dir_cache_survives_directory_tree_deletion() {
        use std::os::fd::AsRawFd;

        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        b.make_dir("/pkg").unwrap();
        b.make_dir("/pkg/a").unwrap();
        b.make_dir("/pkg/a/b").unwrap();
        b.make_dir("/pkg/a/b/c").unwrap();

        let pkg_fd = b.dir_fd_for(Path::new("pkg")).unwrap().as_raw_fd();
        let a_fd = b.dir_fd_for(Path::new("pkg/a")).unwrap().as_raw_fd();
        let b_fd = b.dir_fd_for(Path::new("pkg/a/b")).unwrap().as_raw_fd();
        let _c_fd = b.dir_fd_for(Path::new("pkg/a/b/c")).unwrap().as_raw_fd();

        // Removing leaf directory `c` must evict `c` but preserve `b`, `a`, and `pkg`.
        assert!(b.remove_entry("/pkg/a/b/c"));
        assert!(b.dir_fd_for(Path::new("pkg/a/b/c")).is_err());
        assert_eq!(
            b.dir_fd_for(Path::new("pkg/a/b")).unwrap().as_raw_fd(),
            b_fd
        );
        assert_eq!(b.dir_fd_for(Path::new("pkg/a")).unwrap().as_raw_fd(), a_fd);
        assert_eq!(b.dir_fd_for(Path::new("pkg")).unwrap().as_raw_fd(), pkg_fd);

        // Removing `b` preserves `a` and `pkg`.
        assert!(b.remove_entry("/pkg/a/b"));
        assert!(b.dir_fd_for(Path::new("pkg/a/b")).is_err());
        assert_eq!(b.dir_fd_for(Path::new("pkg/a")).unwrap().as_raw_fd(), a_fd);
        assert_eq!(b.dir_fd_for(Path::new("pkg")).unwrap().as_raw_fd(), pkg_fd);
    }

    /// A cached dirfd names an INODE, so a rename of the directory would make
    /// it silently serve a path that no longer exists — identity revalidation
    /// cannot catch it, because the inode, ctime and size are all unchanged at
    /// the new location. The directory-topology generation must.
    ///
    /// This asserts the guest-visible outcome rather than a cache internal: a
    /// stat of the OLD path after the rename must fail, and the new path must
    /// work.
    #[cfg(target_os = "macos")]
    #[test]
    fn rename_stops_the_old_directory_path_from_resolving() {
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        assert!(b.stat_cache_active());
        std::fs::create_dir(b.root_path.join("pkg")).unwrap();
        std::fs::write(b.root_path.join("pkg/a"), b"x").unwrap();

        // Warm both caches on the pre-rename topology.
        assert!(b.stat_cache_lookup("/pkg/a").is_some());
        assert!(b.dir_fd_for(Path::new("pkg")).is_ok());

        assert!(
            b.rename_overlay_entry("/pkg", "/moved")
                .unwrap()
                .source_was_owned()
        );

        assert!(
            b.dir_fd_for(Path::new("pkg")).is_err(),
            "the old directory path must not resolve after its rename"
        );
        assert!(
            b.stat_cache_lookup("/pkg/a").is_none(),
            "a leaf under the renamed directory must not be served from cache"
        );
        assert!(
            b.stat_cache_lookup("/moved/a").is_some(),
            "the leaf must be reachable at its new path"
        );
    }

    /// Containment, the invariant the whole cache rests on. A symlink is never
    /// published as a directory, and a path THROUGH a symlink that leaves the
    /// sandbox is refused rather than cached — the caller then keeps its exact
    /// existing fallback, which re-roots absolute targets at the guest root.
    #[cfg(target_os = "macos")]
    #[test]
    fn dir_cache_refuses_a_symlink_that_escapes_the_sandbox() {
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(outside.path().join("target")).unwrap();
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();

        // An absolute symlink pointing clean out of the sandbox.
        std::os::unix::fs::symlink(outside.path(), scratch_root.path().join("escape")).unwrap();

        assert!(
            b.dir_fd_for(Path::new("escape")).is_err(),
            "a symlink leaf must not be resolved as a directory (O_NOFOLLOW)"
        );
        assert!(
            b.dir_fd_for(Path::new("escape/target")).is_err(),
            "a path through a symlink out of the sandbox must be refused"
        );
        let cache = b.dir_cache.lock();
        assert!(
            !cache.contains_key(Path::new("escape"))
                && !cache.contains_key(Path::new("escape/target")),
            "nothing reached through a symlink may be published, got {:?}",
            cache.keys().collect::<Vec<_>>()
        );
    }

    // -- may_have_fifo_nodes durable marker ---------------------------

    #[cfg(target_os = "macos")]
    #[test]
    fn host_may_have_fifo_nodes_tracks_durable_marker() {
        let scratch = tempfile::TempDir::new().unwrap();
        let a = HostFsBackend::attach(scratch.path(), std::sync::Arc::default()).unwrap();
        assert!(!a.may_have_fifo_nodes(), "fresh scratch has no FIFOs");
        // Regular activity does not flip it, even across a structural
        // generation bump (which forces a durable-marker re-read).
        a.set_file_contents("/plain", b"x".to_vec()).unwrap();
        a.coherence.bump_generation();
        assert!(!a.may_have_fifo_nodes());

        a.create_fifo("/f", 0o600).unwrap();
        assert!(a.may_have_fifo_nodes(), "creator sees its own FIFO");

        // A SEPARATE handle on the same scratch — the stand-in for a sibling
        // carrick process (`mkfifo f` in one guest process, `cat f` in
        // another): the DURABLE marker must answer, where an in-process flag
        // would silently say false and route the FIFO open down the blocking
        // regular-file path.
        let b = HostFsBackend::attach(scratch.path(), std::sync::Arc::clone(a.cache_coherence()))
            .unwrap();
        assert!(b.may_have_fifo_nodes());
    }

    /// HostFsBackend must survive `libc::fork(2)`: the apt-resolver
    /// regression under `--fs host` had the symptom of a forked
    /// child carrick process reading /etc/hosts via the inherited
    /// cap-std Dir fd and somehow not seeing the seeded content.
    /// This test reproduces the exact pattern (seed in parent, read
    /// in `libc::fork` child) to nail down whether cap-std's openat
    /// against an inherited dir fd returns the right bytes.
    #[cfg(all(test, target_os = "macos"))]
    #[test]
    fn host_backend_survives_libc_fork_for_etc_hosts() {
        let (b, scratch) = host_backend();
        b.make_dir("/etc").unwrap();
        b.set_file_contents("/etc/hosts", b"151.101.194.132\tdeb.debian.org\n".to_vec())
            .unwrap();

        // Pipe the child carrick's read result back to the parent
        // so we can assert on it. The child must see the SAME bytes
        // the parent wrote.
        let mut pipefd: [i32; 2] = [0, 0];
        assert_eq!(unsafe { libc::pipe(pipefd.as_mut_ptr()) }, 0);
        let (read_end, write_end) = (pipefd[0], pipefd[1]);

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // Child: read /etc/hosts via the inherited backend, write
            // the result to the pipe, then _exit so we bypass Rust
            // destructors that might race with the parent's view.
            unsafe { libc::close(read_end) };
            let buf = b.file_contents("/etc/hosts").unwrap_or_default();
            unsafe {
                libc::write(write_end, buf.as_ptr() as *const _, buf.len());
                libc::close(write_end);
                libc::_exit(0);
            }
        }
        // Parent: read what the child saw.
        unsafe { libc::close(write_end) };
        let mut got = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(read_end, chunk.as_mut_ptr() as *mut _, chunk.len()) };
            if n <= 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n as usize]);
        }
        unsafe { libc::close(read_end) };
        let mut status = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };

        assert_eq!(
            String::from_utf8_lossy(&got),
            "151.101.194.132\tdeb.debian.org\n",
            "forked child read different bytes from /etc/hosts than the parent wrote"
        );
        drop(scratch);
    }

    /// Pin this process's descriptor table shut for the guard's lifetime: a zero
    /// soft limit leaves existing descriptors valid but makes every new host
    /// `open`, `dup` or `openat` fail `EMFILE`, even if another task closes a
    /// lower descriptor. Restores the limit on drop.
    /// Requires the serial `just test` lane (a process-wide limit).
    struct DescriptorTableShut {
        saved: libc::rlimit,
    }

    impl DescriptorTableShut {
        fn new() -> Self {
            let mut saved: libc::rlimit = unsafe { core::mem::zeroed() };
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut saved) },
                0
            );
            let shut = libc::rlimit {
                rlim_cur: 0,
                rlim_max: saved.rlim_max,
            };
            assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &shut) }, 0);
            Self { saved }
        }
    }

    impl Drop for DescriptorTableShut {
        fn drop(&mut self) {
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.saved) };
        }
    }

    static FS_RLIMIT_TEST_LOCK: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    /// A host `EMFILE` on the guest's own open is the guest's answer, not a
    /// "not servable from here" that the dispatcher lowers to a create (and
    /// then `EINVAL`). LTP `fork09` opens files until `EMFILE` and TBROKs on
    /// any other errno; before this lane every host exhaustion surfaced as
    /// `EINVAL`. The guest is under its own `RLIMIT_NOFILE` (the fd table
    /// enforced that first), so the honest Linux errno is `ENFILE`.
    #[test]
    fn host_descriptor_exhaustion_is_refused_not_unavailable() {
        let _serial = FS_RLIMIT_TEST_LOCK.lock();
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        std::fs::create_dir(b.root_path.join("d")).unwrap();
        std::fs::write(b.root_path.join("d/existing"), b"x").unwrap();
        // Nothing cached: a reclaim under exhaustion must find nothing to
        // free, so the refusal is the only possible outcome.
        b.drop_dir_cache();

        {
            let _shut = DescriptorTableShut::new();
            match b.create_raw_fd("/d/new", 0o644, false) {
                HostFdOpen::Refused(errno) => assert_eq!(errno, LINUX_ENFILE),
                HostFdOpen::Served((fd, _)) => {
                    unsafe { libc::close(fd) };
                    panic!("create served with the descriptor table shut");
                }
                HostFdOpen::Unavailable => panic!("host EMFILE erased to Unavailable"),
            }
            match b.open_raw_fd("/d/existing", false, false, false) {
                HostFdOpen::Refused(errno) => assert_eq!(errno, LINUX_ENFILE),
                HostFdOpen::Served(fd) => {
                    unsafe { libc::close(fd) };
                    panic!("open served with the descriptor table shut");
                }
                HostFdOpen::Unavailable => panic!("host EMFILE erased to Unavailable"),
            }
            match b.open_raw_fd_with_metadata("/d/existing", false, false, false) {
                HostFdOpen::Refused(errno) => assert_eq!(errno, LINUX_ENFILE),
                HostFdOpen::Served((fd, _)) => {
                    unsafe { libc::close(fd) };
                    panic!("open-with-metadata served with the descriptor table shut");
                }
                HostFdOpen::Unavailable => panic!("host EMFILE erased to Unavailable"),
            }
            assert_eq!(
                b.create_file("/d/new2"),
                Err(BackendError::Host(LINUX_ENFILE)),
                "create_file must carry the host refusal, not a bare Io"
            );
        }

        // With the table open again the same calls serve, and a genuine
        // miss stays Unavailable (path semantics belong to the resolver).
        let (fd, _) = b.create_raw_fd("/d/new", 0o644, false).served().unwrap();
        unsafe { libc::close(fd) };
        let fd = b
            .open_raw_fd("/d/existing", false, false, false)
            .served()
            .unwrap();
        unsafe { libc::close(fd) };
        assert!(
            b.open_raw_fd("/d/missing", false, false, false)
                .served()
                .is_none()
        );
    }

    #[test]
    fn host_descriptor_exhaustion_stays_shut_after_lower_fd_released() {
        let _serial = FS_RLIMIT_TEST_LOCK.lock();
        // Releasing a pre-existing descriptor after guard admission must not make a
        // new descriptor allocation possible while the guard is active.
        let released = unsafe { libc::dup(0) };
        assert!(released >= 0);
        let _shut = DescriptorTableShut::new();
        assert_eq!(unsafe { libc::close(released) }, 0);
        let reopened = unsafe { libc::dup(0) };
        let errno = std::io::Error::last_os_error().raw_os_error();
        if reopened >= 0 {
            unsafe { libc::close(reopened) };
        }
        assert_eq!(reopened, -1, "guard admitted a released lower descriptor");
        assert_eq!(errno, Some(libc::EMFILE));
    }

    /// The `open_raw_fd` contract: every host fd the backend hands out is
    /// already `O_NONBLOCK`, across the fast lane, the cap-std path
    /// (create/truncate), `create_raw_fd`, `open_file_readonly` and the
    /// immutable-lower open, so the dispatcher's install sites never pay a
    /// `fcntl` to establish its host-fd invariant.
    #[test]
    fn host_all_opens_are_nonblocking() {
        fn is_nonblocking(fd: i32) -> bool {
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            flags >= 0 && flags & libc::O_NONBLOCK != 0
        }
        fn take(fd: i32) -> bool {
            let ok = is_nonblocking(fd);
            unsafe { libc::close(fd) };
            ok
        }
        let scratch_root = tempfile::TempDir::new().unwrap();
        let b = HostFsBackend::new_in(scratch_root.path()).unwrap();
        std::fs::create_dir(b.root_path.join("d")).unwrap();
        std::fs::write(b.root_path.join("d/f"), b"hello").unwrap();

        // Non-creating reads and writes (fast lane on macOS, cap-std elsewhere).
        assert!(
            take(b.open_raw_fd("/d/f", false, false, false).served().unwrap()),
            "read open"
        );
        assert!(
            take(b.open_raw_fd("/d/f", true, false, false).served().unwrap()),
            "write open"
        );
        // Truncating and creating opens take the cap-std path.
        assert!(
            take(b.open_raw_fd("/d/f", true, false, true).served().unwrap()),
            "trunc open"
        );
        assert!(
            take(b.open_raw_fd("/d/new", true, true, false).served().unwrap()),
            "create open"
        );
        assert!(
            take(
                b.create_raw_fd("/d/created", 0o644, false)
                    .served()
                    .unwrap()
                    .0
            ),
            "create_raw_fd"
        );
        assert!(
            take(b.create_raw_fd("/d/f", 0o644, false).served().unwrap().0),
            "create_raw_fd over an existing file (cap-std fallback)"
        );
        {
            use std::os::fd::AsRawFd as _;
            let file = b.open_file_readonly("/d/f").unwrap();
            assert!(is_nonblocking(file.as_raw_fd()), "open_file_readonly");
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd as _;
            let ImmutableHostFileOpen::Served { file, .. } = b.open_immutable_file_readonly("/d/f")
            else {
                panic!("immutable-lower open should be served");
            };
            assert!(is_nonblocking(file.as_raw_fd()), "immutable-lower open");
        }
    }

    /// (a) `mkdir` of a new child under a 2,000-sibling directory issues <= 1 host `openat`.
    #[cfg(target_os = "macos")]
    #[test]
    fn test_mkdir_2000_siblings_host_openat_budget() {
        use crate::vfs::Vfs as _;
        let (backend, _scratch) = host_backend();
        let mut vfs = crate::vfs::RootFsVfs::new();
        vfs.set_overlay(Box::new(backend));

        vfs.mkdir("/wide", 0o755).unwrap();
        for i in 0..2000 {
            let p = format!("/wide/f_{i:04}");
            vfs.create_file(&p).unwrap();
        }
        // Warm up the directory handle / resolver
        let _ = vfs.dentry_stat("/wide", false);

        reset_test_host_openat_count();

        // Emulate directory creation with mode (as in mkdirat)
        vfs.mkdir("/wide/new_child", 0o755).unwrap();
        let _ = vfs.set_mode("/wide/new_child", 0o755);

        let opens = test_host_openat_count();
        assert!(
            opens <= 1,
            "mkdir under 2,000-sibling dir issued {opens} host openat calls (budget <= 1)"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_mkdir_under_resolved_parent_zero_openat_budget() {
        use crate::vfs::Vfs as _;
        let (backend, _scratch) = host_backend();
        let mut vfs = crate::vfs::RootFsVfs::new();
        vfs.set_overlay(Box::new(backend));

        vfs.mkdir("/parent", 0o755).unwrap();
        // Warm up / resolve parent directory fd in dentry cache
        let _ = vfs.resolved_parent("/parent/dummy").unwrap();

        reset_test_host_openat_count();
        reset_test_host_stat_count();

        vfs.mkdir("/parent/child", 0o755).unwrap();

        let opens = test_host_openat_count();
        let stats = test_host_stat_count();

        assert_eq!(
            opens, 0,
            "mkdir under resolved parent issued {opens} host openat calls (budget 0)"
        );
        assert!(
            stats <= 1,
            "mkdir under resolved parent issued {stats} host stat calls (budget <= 1)"
        );
    }

    /// (b) `getdents64` over a 2,000-entry directory issues <= 1 host `openat` and
    /// <= 1 host stat per entry *only* when the stream reports `DT_UNKNOWN`.
    #[cfg(target_os = "macos")]
    #[test]
    fn test_getdents64_2000_entries_host_openat_and_stat_budget() {
        let (backend, _scratch) = host_backend();
        let lower = RootFs::from_layers(std::iter::empty::<crate::rootfs::LayerSource>()).unwrap();

        backend.make_dir("/wide").unwrap();
        for i in 0..2000 {
            let p = format!("/wide/f_{i:04}");
            backend.create_file(&p).unwrap();
        }

        reset_test_host_openat_count();
        reset_test_host_stat_count();

        // Stream directory entries as getdents64 does via try_layered_stream_dirents with fallback
        let entries =
            try_layered_stream_dirents(&backend, Some(&lower), "/wide").unwrap_or_else(|| {
                layered_directory_entries(&backend, Some(&lower), "/wide").unwrap_or_default()
            });

        assert_eq!(entries.len(), 2000);
        let opens = test_host_openat_count();
        let stats = test_host_stat_count();

        assert!(
            opens <= 1,
            "getdents64 over 2,000-entry dir issued {opens} host openat calls (budget <= 1)"
        );
        // On APFS, readdir yields DT_REG for files, so 0 per-entry stats are needed.
        assert_eq!(
            stats, 0,
            "getdents64 over 2,000-entry dir issued {stats} host stat calls when types are known (budget 0)"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_getdents64_marker_node_per_directory_interference_budget() {
        let (backend, _scratch) = host_backend();

        // Directory /a has a marker node (socket)
        backend.make_dir("/a").unwrap();
        backend.create_socket("/a/sock", 0o600).unwrap();

        // Directory /b has 2,000 plain files
        backend.make_dir("/b").unwrap();
        for i in 0..2000 {
            let p = format!("/b/f_{i:04}");
            backend.create_file(&p).unwrap();
        }

        reset_test_host_openat_count();
        reset_test_host_stat_count();

        // getdents64 over /b via try_layered_stream_dirents with fallback
        let entries = try_layered_stream_dirents(&backend, None, "/b")
            .unwrap_or_else(|| layered_directory_entries(&backend, None, "/b").unwrap());

        assert_eq!(entries.len(), 2000);

        let opens = test_host_openat_count();
        let stats = test_host_stat_count();

        assert!(
            opens <= 1,
            "getdents64 over /b issued {opens} host openat calls (budget <= 1)"
        );
        assert_eq!(
            stats, 0,
            "getdents64 over /b issued {stats} host stat calls (budget 0)"
        );
    }

    /// (c) `stat` of an existing path resolved through `namei` issues 0 host `openat`
    /// (`fstatat` on parent dirfd; `stat_cache_get_or_fill` must not open).
    #[cfg(target_os = "macos")]
    #[test]
    fn test_stat_existing_path_namei_zero_host_openat() {
        let (backend, _scratch) = host_backend();

        backend.make_dir("/wide").unwrap();
        for i in 0..2000 {
            let p = format!("/wide/f_{i:04}");
            backend.create_file(&p).unwrap();
        }

        // Set an owner on one entry so that the tree metadata markers are stamped
        // and serves_plain_metadata() returns false.
        backend
            .set_owner("/wide/f_0000", Some(NsUid::new(1000)), None)
            .unwrap();
        assert!(
            !backend.serves_plain_metadata(),
            "tree must have metadata markers stamped"
        );

        // Warm up the parent dirfd in dir_cache
        let _ = backend.stat_cache_get_or_fill(Path::new("wide/f_0001"));

        reset_test_host_openat_count();
        reset_test_host_stat_count();

        // Stat an existing file in the directory
        let res = backend.stat_cache_get_or_fill(Path::new("wide/f_0002"));
        assert!(res.is_some(), "stat should succeed");

        let opens = test_host_openat_count();
        let stats = test_host_stat_count();

        assert_eq!(
            opens, 0,
            "stat of existing path issued {opens} host openat calls (budget 0)"
        );
        assert_eq!(
            stats, 1,
            "stat of existing path issued {stats} host stat calls (expected 1 fstatat)"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_mkdir_mode_fidelity_under_host_umask() {
        use crate::vfs::Vfs as _;
        let (backend, scratch) = host_backend();
        let mut vfs = crate::vfs::RootFsVfs::new();
        vfs.set_overlay(Box::new(backend));

        let old_umask = unsafe { libc::umask(0o022) };
        struct UmaskGuard(libc::mode_t);
        impl Drop for UmaskGuard {
            fn drop(&mut self) {
                unsafe { libc::umask(self.0) };
            }
        }
        let _guard = UmaskGuard(old_umask);

        let test_modes: &[(u32, &str)] = &[
            (0o777, "/d777"),
            (0o775, "/d775"),
            (0o2775, "/d2775"),
            (0o700, "/d700"),
        ];

        for &(mode, path) in test_modes {
            vfs.mkdir(path, mode).unwrap();
            let disk_path = scratch.path().join(path.trim_start_matches('/'));
            let c_path = std::ffi::CString::new(disk_path.to_str().unwrap()).unwrap();
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            assert_eq!(rc, 0);
            let on_disk_mode = (st.st_mode as u32) & 0o7777;
            assert_eq!(
                on_disk_mode, mode,
                "on-disk mode for {path} requested {mode:#o} got {on_disk_mode:#o}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_name_matches_on_disk_bounds_directory_entry_visits_with_siblings() {
        let (b, _scratch) = host_backend();
        b.make_dir("/wide_unicode").unwrap();
        for i in 0..200 {
            let path = format!("/wide_unicode/sibling_{i:04}.txt");
            b.create_file(&path).unwrap();
        }
        b.create_file("/wide_unicode/café").unwrap();

        b.reset_name_validation_dir_entries();

        assert!(
            b.name_matches_on_disk(Path::new("wide_unicode/café")),
            "exact on-disk NFC name must match"
        );

        let visits = b.name_validation_dir_entries();
        assert_eq!(
            visits, 0,
            "macOS single-leaf query must visit 0 directory entries (got {visits})"
        );

        assert!(
            !b.name_matches_on_disk(Path::new("wide_unicode/cafe\u{0301}")),
            "NFD alias must not match NFC stored file"
        );

        assert!(
            !b.name_matches_on_disk(Path::new("wide_unicode/nonexistent_é")),
            "non-existent leaf must return false"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_name_matches_on_disk_hardlinks_symlinks_directories() {
        let (b, _scratch) = host_backend();
        b.make_dir("/hl_dir").unwrap();
        b.create_file("/hl_dir/f_é").unwrap();
        b.hard_link("/hl_dir/f_é", "/hl_dir/hl_é").unwrap();

        assert!(b.name_matches_on_disk(Path::new("hl_dir/hl_é")));
        assert!(!b.name_matches_on_disk(Path::new("hl_dir/hl_e\u{0301}")));

        b.symlink("f_é", "/hl_dir/sym_é").unwrap();
        assert!(b.name_matches_on_disk(Path::new("hl_dir/sym_é")));
        assert!(!b.name_matches_on_disk(Path::new("hl_dir/sym_e\u{0301}")));

        b.make_dir("/hl_dir/sub_é").unwrap();
        assert!(b.name_matches_on_disk(Path::new("hl_dir/sub_é")));
        assert!(!b.name_matches_on_disk(Path::new("hl_dir/sub_e\u{0301}")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_decode_getattrlist_cmn_name_malformed_buffer_rejections() {
        use crate::fs_backend::host::decode_getattrlist_cmn_name;

        // 1. Truncated header (< 12 bytes)
        assert_eq!(decode_getattrlist_cmn_name(&[]), Err(()));
        assert_eq!(decode_getattrlist_cmn_name(&[0u8; 4]), Err(()));
        assert_eq!(decode_getattrlist_cmn_name(&[0u8; 11]), Err(()));

        // 2. Invalid total_len (< 12)
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&8u32.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 3. total_len exceeds buffer slice
        let mut buf = [0u8; 20];
        buf[0..4].copy_from_slice(&50u32.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 4. Negative attr_offset
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&24u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&(-1i32).to_ne_bytes());
        buf[8..12].copy_from_slice(&4u32.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 5. attr_offset puts start before header (< 12)
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&24u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&4i32.to_ne_bytes()); // start = 4 + 4 = 8 (< 12)
        buf[8..12].copy_from_slice(&4u32.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 6. attr_offset puts start past total_len
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&20i32.to_ne_bytes()); // start = 24 > 20
        buf[8..12].copy_from_slice(&4u32.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 7. Zero attr_len
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&8i32.to_ne_bytes());
        buf[8..12].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 8. attr_len overflows total_len
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&8i32.to_ne_bytes()); // start = 12
        buf[8..12].copy_from_slice(&10u32.to_ne_bytes()); // end = 22 > 20
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 9. Integer overflow in attr_len
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&8i32.to_ne_bytes());
        buf[8..12].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 10. Missing terminating NUL byte
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&18u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&8i32.to_ne_bytes()); // start = 12
        buf[8..12].copy_from_slice(&6u32.to_ne_bytes()); // len = 6, end = 18
        buf[12..18].copy_from_slice(b"caf\xC3\xA9X"); // non-zero terminator
        assert_eq!(decode_getattrlist_cmn_name(&buf), Err(()));

        // 11. Valid buffer with exact UTF-8 name "café"
        let mut buf = [0u8; 32];
        buf[0..4].copy_from_slice(&18u32.to_ne_bytes());
        buf[4..8].copy_from_slice(&8i32.to_ne_bytes()); // start = 12
        buf[8..12].copy_from_slice(&6u32.to_ne_bytes()); // len = 6, end = 18
        buf[12..18].copy_from_slice(b"caf\xC3\xA9\0");
        let decoded = decode_getattrlist_cmn_name(&buf).expect("valid buffer must decode");
        assert_eq!(decoded, "café".as_bytes());
        assert_ne!(decoded, "cafe\u{0301}".as_bytes());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_lower_open_defers_parent_and_directory_semantics() {
        let (backend, _scratch) = host_backend();
        backend
            .set_file_contents("/real/file.txt", vec![1])
            .unwrap();
        backend.make_dir("/nested/subdir").unwrap();
        backend.symlink("nested/subdir", "/link").unwrap();
        backend.set_file_contents("/regular", vec![2]).unwrap();

        reset_test_host_openat_count();
        assert!(matches!(
            backend.open_immutable_file_readonly("/real/file.txt"),
            ImmutableHostFileOpen::Served { .. }
        ));
        assert!(test_host_openat_count() > 0);

        for path in [
            "/link/../real/file.txt",
            "/missing/../real/file.txt",
            "/regular/../real/file.txt",
            "/real/file.txt/",
            "/real/file.txt/.",
        ] {
            reset_test_host_openat_count();
            reset_test_host_stat_count();
            assert!(
                matches!(
                    backend.open_immutable_file_readonly(path),
                    ImmutableHostFileOpen::Fallback
                ),
                "immutable lower must defer {path} to the resolver"
            );
            assert_eq!(
                test_host_openat_count(),
                0,
                "attempted host open for {path}"
            );
            assert_eq!(test_host_stat_count(), 0, "attempted host stat for {path}");
        }
    }

    /// Immutable-lower `open_immutable_file_readonly` and
    /// `RootFsVfs::open_immutable_lower_readonly` must NEVER treat an ancestor
    /// symlink as a proven `Missing` (or serve a stale lower file through it).
    ///
    /// Covers both P0 regression shapes on a72e136d0:
    /// 1. Lower `/alias -> <lower_abs>/inner` with `inner/sub` in lower and
    ///    `/<lower_abs>/inner/sub/leak.txt` in the sparse upper (no upper
    ///    symlinks or whiteouts). `missing_below_contained_ancestor` previously
    ///    issued a root-relative multi-component
    ///    `openat(root_fd, "alias/sub", O_NOFOLLOW)`, which followed `alias` on
    ///    the host root into `<lower_abs>/inner/sub`, passed prefix-only
    ///    `fd_contained_under`, and returned authoritative `Missing` (ENOENT)
    ///    for an existing upper file.
    /// 2. Chained relative symlinks in a single immutable lower (`/a -> b/c`,
    ///    `/b/c/d -> ../target`, `/b/target/sub/file.txt`, empty upper):
    ///    `dir_fd_for("a/d/sub")` returns `ENOENT` (#2490), and the
    ///    root-relative multi-component ancestor probe followed `a/d/sub`
    ///    inside `lower` and returned authoritative `Missing` instead of
    ///    `Fallback`.
    /// 3. Relative lower symlink `/jump -> real` with `/real/sub` in lower and
    ///    upper-only + upper-shadowed files under `/real/sub`: must return
    ///    `Fallback` (neither `Missing` nor stale lower `Served`).
    #[cfg(target_os = "macos")]
    #[test]
    fn immutable_lower_open_falls_back_through_ancestor_symlinks() {
        use crate::vfs::RootFsVfs;

        let make_vfs = |lower: &Path, upper: &Path| {
            let rootfs = RootFs::from_immutable_host_dir(lower).unwrap();
            let mut overlay = HostFsBackend::from_path(upper).unwrap();
            overlay.enable_sparse_upper_fast_miss();
            let mut vfs = RootFsVfs::with_rootfs(rootfs);
            vfs.set_overlay(Box::new(overlay));
            vfs
        };

        // Shape 1: `/alias -> <lower_abs>/inner` in lower, file in sparse upper.
        {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("inner/sub")).unwrap();
            let lower_abs = std::fs::canonicalize(lower.path()).unwrap();
            std::os::unix::fs::symlink(lower_abs.join("inner"), lower.path().join("alias"))
                .unwrap();
            let upper_target_dir = upper
                .path()
                .join(lower_abs.strip_prefix("/").unwrap())
                .join("inner/sub");
            std::fs::create_dir_all(&upper_target_dir).unwrap();
            std::fs::write(upper_target_dir.join("leak.txt"), b"upper bytes").unwrap();

            let lower_backend = HostFsBackend::from_path(lower.path()).unwrap();
            assert!(
                matches!(
                    lower_backend.open_immutable_file_readonly("/alias/sub/leak.txt"),
                    ImmutableHostFileOpen::Fallback
                ),
                "absolute host-alias ancestor symlink must fail closed to Fallback, never Missing"
            );
            let vfs = make_vfs(lower.path(), upper.path());
            assert!(
                matches!(
                    vfs.open_immutable_lower_readonly("/alias/sub/leak.txt"),
                    ImmutableHostFileOpen::Fallback
                ),
                "RootFsVfs immutable-lower open must fall back through /alias to serve upper file"
            );
        }

        // Shape 2: chained relative symlinks `/a -> b/c`, `/b/c/d -> ../target`,
        // `/b/target/sub/file.txt` in a single immutable lower (empty upper).
        {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("b/c")).unwrap();
            std::fs::create_dir_all(lower.path().join("b/target/sub")).unwrap();
            std::fs::write(
                lower.path().join("b/target/sub/file.txt"),
                b"chained target bytes",
            )
            .unwrap();
            std::os::unix::fs::symlink("b/c", lower.path().join("a")).unwrap();
            std::os::unix::fs::symlink("../target", lower.path().join("b/c/d")).unwrap();

            let lower_backend = HostFsBackend::from_path(lower.path()).unwrap();
            assert!(
                matches!(
                    lower_backend.open_immutable_file_readonly("/a/d/sub/file.txt"),
                    ImmutableHostFileOpen::Fallback
                ),
                "chained relative symlinks in immutable lower must fail closed to Fallback, never Missing"
            );
            let vfs = make_vfs(lower.path(), upper.path());
            assert!(
                matches!(
                    vfs.open_immutable_lower_readonly("/a/d/sub/file.txt"),
                    ImmutableHostFileOpen::Fallback
                ),
                "RootFsVfs immutable-lower open must fall back on chained relative symlinks"
            );
        }

        // Shape 3: relative lower symlink `/jump -> real` with `/real/sub` in
        // lower and upper-only + upper-shadowed files under `/real/sub`.
        {
            let lower = tempfile::TempDir::new().unwrap();
            let upper = tempfile::TempDir::new().unwrap();
            std::fs::create_dir_all(lower.path().join("real/sub")).unwrap();
            std::fs::write(lower.path().join("real/sub/shadowed.txt"), b"lower bytes").unwrap();
            std::os::unix::fs::symlink("real", lower.path().join("jump")).unwrap();
            std::fs::create_dir_all(upper.path().join("real/sub")).unwrap();
            std::fs::write(
                upper.path().join("real/sub/upper_only.txt"),
                b"upper-only bytes",
            )
            .unwrap();
            std::fs::write(
                upper.path().join("real/sub/shadowed.txt"),
                b"upper-shadow bytes",
            )
            .unwrap();

            let lower_backend = HostFsBackend::from_path(lower.path()).unwrap();
            assert!(
                matches!(
                    lower_backend.open_immutable_file_readonly("/jump/sub/upper_only.txt"),
                    ImmutableHostFileOpen::Fallback
                ),
                "missing leaf under relative ancestor symlink must fail closed to Fallback, never Missing"
            );
            assert!(
                matches!(
                    lower_backend.open_immutable_file_readonly("/jump/sub/shadowed.txt"),
                    ImmutableHostFileOpen::Fallback
                ),
                "existing leaf under relative ancestor symlink must fail closed to Fallback, never stale lower Served"
            );
            let vfs = make_vfs(lower.path(), upper.path());
            assert!(matches!(
                vfs.open_immutable_lower_readonly("/jump/sub/upper_only.txt"),
                ImmutableHostFileOpen::Fallback
            ));
            assert!(matches!(
                vfs.open_immutable_lower_readonly("/jump/sub/shadowed.txt"),
                ImmutableHostFileOpen::Fallback
            ));

            // Positive controls: symlink-free paths still serve and prove misses.
            assert!(matches!(
                lower_backend.open_immutable_file_readonly("/real/sub/shadowed.txt"),
                ImmutableHostFileOpen::Served { .. }
            ));
            assert!(matches!(
                lower_backend.open_immutable_file_readonly("/real/sub/absent.txt"),
                ImmutableHostFileOpen::Missing
            ));
            assert!(matches!(
                lower_backend.open_immutable_file_readonly("/real/no_such_dir/absent.txt"),
                ImmutableHostFileOpen::Missing
            ));
            assert!(matches!(
                lower_backend.open_immutable_file_readonly("/absent_top.txt"),
                ImmutableHostFileOpen::Missing
            ));
        }
    }

    /// Cross-platform unit proof for `HostFsBackend::resolve_parent_nofollow`:
    /// every ancestor symlink (absolute host-alias, chained relative, or plain
    /// relative — both cold and after `dir_fd_for` warms `dir_cache` with
    /// `via_symlink = true`) and every non-directory ancestor fails closed to
    /// `NofollowParent::Fallback`, while a missing component beneath a proven
    /// symlink-free directory chain reports `MissingBelowContainedAncestor`.
    #[test]
    fn resolve_parent_nofollow_rejects_ancestor_symlinks_cold_and_warm() {
        use host::NofollowParent;

        let scratch = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(scratch.path().join("inner/sub")).unwrap();
        std::fs::create_dir_all(scratch.path().join("b/c")).unwrap();
        std::fs::create_dir_all(scratch.path().join("b/target/sub")).unwrap();
        std::fs::create_dir_all(scratch.path().join("real/sub")).unwrap();
        std::fs::write(scratch.path().join("real/file.txt"), b"x").unwrap();

        let root_abs = std::fs::canonicalize(scratch.path()).unwrap();
        std::os::unix::fs::symlink(root_abs.join("inner"), scratch.path().join("alias")).unwrap();
        std::os::unix::fs::symlink("b/c", scratch.path().join("a")).unwrap();
        std::os::unix::fs::symlink("../target", scratch.path().join("b/c/d")).unwrap();
        std::os::unix::fs::symlink("real", scratch.path().join("jump")).unwrap();

        let backend = HostFsBackend::from_path(scratch.path()).unwrap();

        // Cold checks across all three symlink shapes + non-directory ancestor.
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("alias/sub")),
            NofollowParent::Fallback
        ));
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("a/d/sub")),
            NofollowParent::Fallback
        ));
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("jump/sub")),
            NofollowParent::Fallback
        ));
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("real/file.txt/child")),
            NofollowParent::Fallback
        ));

        // Warm `dir_cache` through `dir_fd_for` (which follows `jump -> real` and
        // caches `jump` and `jump/sub` with `via_symlink = true`). The nofollow
        // walk must still reject both exact and descendant cache hits.
        assert!(backend.dir_fd_for(Path::new("jump/sub")).is_ok());
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("jump")),
            NofollowParent::Fallback
        ));
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("jump/sub")),
            NofollowParent::Fallback
        ));
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("jump/sub/missing_dir")),
            NofollowParent::Fallback
        ));

        // Symlink-free directories resolve (cold and warm) and prove missing subtrees.
        let NofollowParent::Dir(root_fd) = backend.resolve_parent_nofollow(Path::new("")) else {
            panic!("empty parent must resolve to root dirfd");
        };
        assert_eq!(
            host_dir_identity(root_fd.as_raw_fd()).unwrap(),
            host_dir_identity(backend.root_fd.as_raw_fd()).unwrap()
        );
        let NofollowParent::Dir(cold_sub_fd) =
            backend.resolve_parent_nofollow(Path::new("real/sub"))
        else {
            panic!("cold real/sub must resolve to dirfd");
        };
        let NofollowParent::Dir(warm_sub_fd) =
            backend.resolve_parent_nofollow(Path::new("real/sub"))
        else {
            panic!("warm real/sub must resolve to dirfd");
        };
        assert_eq!(
            host_dir_identity(cold_sub_fd.as_raw_fd()).unwrap(),
            host_dir_identity(warm_sub_fd.as_raw_fd()).unwrap()
        );
        assert!(matches!(
            backend.resolve_parent_nofollow(Path::new("real/no_such_dir/deeper")),
            NofollowParent::MissingBelowContainedAncestor
        ));
    }

    #[test]
    fn write_file_range_preserves_peer_extension_on_windowed_file() {
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        let _window_guard = crate::host_size::test_resize_hook::lock_window_tests();
        struct SendOnDrop(Option<std::sync::mpsc::SyncSender<()>>);
        impl Drop for SendOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.try_send(());
                }
            }
        }
        let scratch = tempfile::tempdir().unwrap();
        let backend = HostFsBackend::from_path(scratch.path()).unwrap();
        backend.create_file("/win").unwrap();
        let raw_pin_fd = backend
            .open_raw_fd("/win", true, false, false)
            .into_backend_result()
            .unwrap();
        let pin_file = unsafe { OwnedFd::from_raw_fd(raw_pin_fd) };
        let _pin = crate::host_size::record(pin_file.as_fd()).unwrap();

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (proceed_tx, proceed_rx) = std::sync::mpsc::sync_channel(1);
        std::thread::scope(|scope| {
            let mut proceed_guard = SendOnDrop(Some(proceed_tx));
            let ha = scope.spawn(|| {
                super::host::test_write_range_hook::install_pause(entered_tx, proceed_rx);
                backend.write_file_range("/win", 0, &[0x11u8; 4096], 8192)
            });
            entered_rx.recv().unwrap();
            let raw_peer_fd = backend
                .open_raw_fd("/win", true, false, false)
                .into_backend_result()
                .unwrap();
            let peer_file = unsafe { OwnedFd::from_raw_fd(raw_peer_fd) };
            {
                let payload = [0x22u8; 4096];
                let n = crate::host_size::write_admitted(peer_file.as_fd(), |fd| unsafe {
                    libc::pwrite(
                        fd.as_raw_fd(),
                        payload.as_ptr().cast(),
                        payload.len(),
                        12288,
                    )
                });
                assert_eq!(n, 4096);
            }
            let _ = proceed_guard.0.take().unwrap().send(());
            assert_eq!(
                ha.join().unwrap(),
                Ok(()),
                "write_file_range must preserve concurrent peer extension on a windowed inode"
            );
        });
        let st = backend.metadata("/win").unwrap();
        assert_eq!(st.size, 16384);
    }
}

/// #3615 (round 2, P0-2): attaching an upper sweeps the copy-up staging a
/// crashed carrier left in its Carrick work directory, through the
/// production `HostFsBackend::attach`, and keeps a live mount's. A mount
/// directory whose lock is free, or that has no lock (its maker died before
/// locking it), is removed with its staged copy; the live mount that shares
/// the upper keeps its directory and can still copy up.
#[test]
fn copy_up_work_sweep_at_attach_keeps_live_mounts() {
    let meta = CopyUpMetadata {
        mode: 0o644,
        owner: None,
        times: None,
        xattrs: Vec::new(),
    };
    let upper = tempfile::tempdir().unwrap();
    let live = HostFsBackend::attach(upper.path(), std::sync::Arc::default()).unwrap();
    live.create_file_from_rootfs("/a", std::sync::Arc::from(&b"abc"[..]), meta.clone())
        .unwrap();
    let work = upper.path().join(host::COPY_UP_WORK_DIR);
    let mounts = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&work)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("m."))
            .collect();
        names.sort();
        names
    };
    let live_mounts = mounts();
    assert_eq!(
        live_mounts.len(),
        1,
        "the live mount's directory: {live_mounts:?}"
    );
    let stale = work.join("m.dead");
    std::fs::create_dir(&stale).unwrap();
    std::fs::write(stale.join(".carrick.lock"), b"").unwrap();
    std::fs::write(stale.join("7"), b"partial").unwrap();
    std::fs::create_dir(work.join("m.unlocked")).unwrap();

    let _second = HostFsBackend::attach(upper.path(), std::sync::Arc::default()).unwrap();

    assert_eq!(
        mounts(),
        live_mounts,
        "the sweep removes exactly the dead mounts"
    );
    live.create_file_from_rootfs("/b", std::sync::Arc::from(&b"def"[..]), meta)
        .unwrap();
    assert_eq!(std::fs::read(upper.path().join("b")).unwrap(), b"def");
}

/// #3748 review P0-1: `HostFsBackend::set_times` answers the host errno of
/// a refused `futimens` (and `set_owner`/`set_mode` that of a refused
/// `fsetxattr`), failed at the real host call, instead of collapsing it to
/// `BackendError::Io` or dropping it.
#[test]
fn host_metadata_setters_answer_the_host_errno() {
    use host::test_copy_up_fault::{self, Step};
    let upper = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(upper.path()).unwrap();
    backend.create_file("/f").unwrap();
    type Setter<'a> = &'a dyn Fn() -> Result<(), BackendError>;
    let cases: [(Step, i32, Setter<'_>); 3] = [
        (Step::Times, libc::EDQUOT, &|| {
            backend.set_times("/f", None, Some((200, 456)), false)
        }),
        (Step::OwnerXattr, libc::EIO, &|| {
            backend.set_owner("/f", Some(NsUid::new(0x8001_2345)), Some(NsGid::new(7)))
        }),
        (Step::ModeXattr, libc::ENOSPC, &|| {
            backend.set_mode("/f", 0o444)
        }),
    ];
    for (step, errno, call) in cases {
        test_copy_up_fault::fail_next(step, errno);
        let result = call();
        assert!(
            !test_copy_up_fault::armed(),
            "{step:?} never reached its host call"
        );
        test_copy_up_fault::disarm();
        assert_eq!(
            result,
            Err(BackendError::Host(crate::host_to_linux_errno(errno))),
            "{step:?}"
        );
        assert_eq!(call(), Ok(()), "{step:?} without the fault");
    }
}

/// Make `dir` non-writable for the test's lifetime, restoring it on drop so
/// the temporary directory can be removed.
struct ReadOnlyDir<'a>(&'a std::path::Path);

impl<'a> ReadOnlyDir<'a> {
    fn new(dir: &'a std::path::Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        Self(dir)
    }
}

impl Drop for ReadOnlyDir<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o755));
    }
}

/// #3748 fix round: on an upper whose ROOT the host will not let Carrick
/// stamp (a host `/` mounted by an unprivileged carrier, here a 0o555
/// root), the guest's chmod, chown and owner-carrying copy-up answer only
/// their own host calls: they succeed, and every later reader (this
/// backend, and a fresh attach of the same upper in a new cohort) reads the
/// guest mode and owner back instead of trusting the unstampable root's
/// missing marker.
#[test]
fn unstampable_root_keeps_guest_metadata_writes_and_their_read_back() {
    if unsafe { libc::geteuid() } == 0 {
        // Root bypasses the directory permission this witness relies on.
        return;
    }
    let upper = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::attach(upper.path(), std::sync::Arc::default()).unwrap();
    backend.make_dir("/d").unwrap();
    backend.create_file("/d/f").unwrap();
    // Create the copy-up work directory while the root is still writable.
    let plain = CopyUpMetadata {
        mode: 0o644,
        owner: None,
        times: None,
        xattrs: Vec::new(),
    };
    backend
        .create_file_from_rootfs("/d/warm", std::sync::Arc::from(&b"w"[..]), plain)
        .unwrap();
    let _read_only = ReadOnlyDir::new(upper.path());

    let uid = NsUid::new(0x8001_2345);
    let gid = NsGid::new(0x4000_0007);
    assert_eq!(backend.set_owner("/d/f", Some(uid), Some(gid)), Ok(()));
    assert_eq!(backend.set_mode("/d/f", 0o444), Ok(()));
    let owned = CopyUpMetadata {
        mode: 0o440,
        owner: Some((NsUid::new(0x8000_0101), NsGid::new(0x4000_0202))),
        times: None,
        xattrs: Vec::new(),
    };
    assert_eq!(
        backend.create_file_from_rootfs("/d/c", std::sync::Arc::from(&b"abc"[..]), owned),
        Ok(())
    );

    let fresh = HostFsBackend::attach(upper.path(), std::sync::Arc::default()).unwrap();
    for (who, reader) in [("writer", &backend), ("fresh cohort", &fresh)] {
        assert!(
            !reader.serves_plain_metadata(),
            "{who}: an unstampable root's absent marker proves nothing"
        );
        let st = reader.real_stat("/d/f", false).unwrap();
        assert_eq!(
            (st.uid, st.gid, st.mode & 0o7777),
            (uid, gid, 0o444),
            "{who}"
        );
        let st = reader.real_stat("/d/c", false).unwrap();
        assert_eq!(
            (st.uid, st.gid, st.mode & 0o7777),
            (NsUid::new(0x8000_0101), NsGid::new(0x4000_0202), 0o440),
            "{who}"
        );
    }
}

/// #3748 fix round: a refused root-marker stamp on a root that LOOKS
/// stampable (a transient host error, failed at the real `fsetxattr`) is
/// recorded in the cohort's shared unavailable set: the guest's chown still
/// succeeds, and a sibling of the same cohort (a host-fork child shares the
/// coherence page) reads the marker as unknown instead of serving plain
/// host metadata over the uid xattr the chown wrote.
#[test]
fn refused_root_marker_stamp_keeps_the_cohort_reading_guest_metadata() {
    use host::test_copy_up_fault::{self, Step};
    let upper = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::attach(upper.path(), std::sync::Arc::default()).unwrap();
    backend.create_file("/f").unwrap();
    let sibling = HostFsBackend::attach(upper.path(), backend.coherence.clone()).unwrap();
    assert!(sibling.serves_plain_metadata(), "fresh upper is plain");

    let uid = NsUid::new(0x8001_2345);
    test_copy_up_fault::fail_next(Step::MetaRootMarker, libc::EIO);
    let result = backend.set_owner("/f", Some(uid), None);
    assert!(
        !test_copy_up_fault::armed(),
        "set_owner never reached the root-marker stamp"
    );
    test_copy_up_fault::disarm();
    assert_eq!(result, Ok(()), "the marker is Carrick's, not the guest's");
    assert!(
        !sibling.serves_plain_metadata(),
        "a sibling must not trust the marker the host refused"
    );
    assert_eq!(
        sibling.real_stat("/f", false).unwrap().uid,
        uid,
        "the sibling reads the chown back"
    );
}

/// #3748 round 4 (P0-2): the copy-up work directory is outside the guest
/// namespace at the backend boundary, whatever spelling reaches it. A caller
/// that forgot the path codec hands the VFS the raw host name; after a
/// copy-up has made the directory, the backend and the production
/// `RootFsVfs` answer as if it does not exist: the direct name, `..` from a
/// child, a symlink whose host target names it, readdir, and every
/// create/link/rename/chmod/unlink into it. Nothing in the work
/// directory changes.
#[test]
fn copy_up_work_dir_is_refused_at_the_backend_boundary() {
    use crate::vfs::{RootFsVfs, Vfs as _};
    let lower = tempfile::tempdir().unwrap();
    std::fs::create_dir(lower.path().join("tmp")).unwrap();
    std::fs::write(lower.path().join("a"), b"lower").unwrap();
    let upper = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::attach(upper.path(), std::sync::Arc::default()).unwrap();
    let meta = CopyUpMetadata {
        mode: 0o644,
        owner: None,
        times: None,
        xattrs: Vec::new(),
    };
    backend
        .create_file_from_rootfs("/a", std::sync::Arc::from(&b"lower"[..]), meta)
        .unwrap();
    let work = upper.path().join(host::COPY_UP_WORK_DIR);
    let snapshot = || -> Vec<PathBuf> {
        let mut seen = Vec::new();
        let mut dirs = vec![work.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path.clone());
                }
                seen.push(path);
            }
        }
        seen.sort();
        seen
    };
    // A symlink whose host target text names the work directory (only a
    // caller that skipped the codec can write one).
    let w = format!("/{}", host::COPY_UP_WORK_DIR);
    backend.symlink(&w, "/lnk").unwrap();
    let before = snapshot();
    assert!(
        before.iter().any(|p| p.ends_with(".carrick.sweep.lock")),
        "the copy-up made its work directory: {before:?}"
    );
    // A distinct leaf per step, so no step fails only on its predecessor.
    let probe = |step: &str| format!("{w}/{step}");
    // The backend's own entry points, as the kernel's mknod, link and
    // symlink reach them.
    assert!(backend.metadata(&w).is_none(), "backend metadata");
    assert!(
        backend.metadata("/lnk/.carrick.sweep.lock").is_none(),
        "backend walk through a link to the work directory"
    );
    assert!(
        backend.hard_link("/a", &probe("link")).is_err(),
        "link into it"
    );
    assert!(
        backend.symlink("t", &probe("symlink")).is_err(),
        "symlink into it"
    );
    assert!(backend.make_dir(&probe("mkdir")).is_err(), "mkdir into it");
    assert!(
        backend.create_fifo(&probe("fifo"), 0o600).is_err(),
        "mkfifo into it"
    );
    assert!(
        backend
            .create_device(&probe("mknod"), libc::S_IFCHR as u32 | 0o600, 0)
            .is_err(),
        "mknod into it"
    );

    let mut vfs = RootFsVfs::with_rootfs(
        crate::rootfs::RootFs::from_immutable_host_dir(lower.path()).unwrap(),
    );
    vfs.set_overlay(Box::new(backend));
    let lock = format!("{w}/.carrick.sweep.lock");
    let up = format!("/tmp/../{}", host::COPY_UP_WORK_DIR);
    for path in [&w, &lock, &up, &format!("{up}/.carrick.sweep.lock")] {
        assert!(vfs.lookup(path).is_err(), "lookup {path:?}");
        assert!(
            vfs.lookup_nofollow(path).is_err(),
            "lookup_nofollow {path:?}"
        );
    }
    // A layered readdir of a missing directory lists nothing.
    let lists_nothing = |path: &str| vfs.readdir(path).map_or(true, |e| e.is_empty());
    assert!(lists_nothing(&w), "readdir of the work directory");
    assert!(lists_nothing(&up), "readdir through ..");
    assert!(
        vfs.create_socket(&probe("sock"), 0o755).is_err(),
        "bind's socket node"
    );
    assert!(
        vfs.rename("/a", &probe("rename")).is_err(),
        "rename into it"
    );
    assert!(vfs.chmod(&w, 0o777).is_err(), "chmod");
    assert!(vfs.unlink(&lock).is_err(), "unlink inside it");
    // The reserved name as the leaf of a mutation, at any depth.
    let nested = format!("/tmp/{}", host::COPY_UP_WORK_DIR);
    assert!(vfs.rename("/a", &nested).is_err(), "rename onto the name");
    assert!(
        vfs.create_socket(&nested, 0o755).is_err(),
        "bind onto the name"
    );

    assert_eq!(snapshot(), before, "nothing in the work directory changed");
    assert!(
        vfs.lookup("/a").is_ok(),
        "the copied-up file is still the guest's"
    );
    assert_eq!(std::fs::read(upper.path().join("a")).unwrap(), b"lower");
}

#[test]
fn host_open_anon_fd_returns_independent_extent_fd_across_modes() {
    const PAYLOAD_OFFSET: libc::off_t = 1024 * 1024 + 3;
    const LOGICAL_SIZE: libc::off_t = 1 << 40;

    let scratch = tempfile::tempdir().unwrap();
    let backend = HostFsBackend::from_path(scratch.path()).unwrap();

    for mode in [0o640u32, 0o200u32, 0o000u32] {
        let fds = backend
            .open_anon_fd(mode)
            .unwrap_or_else(|| panic!("open_anon_fd({mode:#o}) returned None"));
        let fd = fds.fd.as_raw_fd();
        let extent_fd = fds.extent_fd.as_raw_fd();
        assert_ne!(fd, extent_fd);

        let mut st_fd: libc::stat = unsafe { std::mem::zeroed() };
        let mut st_ext: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(fd, &mut st_fd) }, 0);
        assert_eq!(unsafe { libc::fstat(extent_fd, &mut st_ext) }, 0);
        assert_eq!((st_fd.st_dev, st_fd.st_ino), (st_ext.st_dev, st_ext.st_ino));
        assert_eq!(st_fd.st_nlink, 0, "mode {mode:#o}: anon inode still linked");
        assert_eq!(
            (st_fd.st_mode as u32) & 0o7777,
            mode,
            "mode {mode:#o}: fchmod did not preserve guest mode",
        );

        let payload = b"not zero";
        assert_eq!(
            unsafe { libc::pwrite(fd, payload.as_ptr().cast(), payload.len(), PAYLOAD_OFFSET,) },
            payload.len() as isize,
        );
        assert_eq!(unsafe { libc::ftruncate(fd, LOGICAL_SIZE) }, 0);
        assert_eq!(unsafe { libc::lseek(fd, 17, libc::SEEK_SET) }, 17);

        let data = carrick_portable::lseek_sparse(extent_fd, 0, carrick_portable::SparseSeek::Data);
        assert!(
            (0..=PAYLOAD_OFFSET).contains(&data),
            "mode {mode:#o}: unexpected SEEK_DATA={data}",
        );
        let hole =
            carrick_portable::lseek_sparse(extent_fd, data, carrick_portable::SparseSeek::Hole);
        assert!(
            ((PAYLOAD_OFFSET + 1)..=LOGICAL_SIZE).contains(&hole),
            "mode {mode:#o}: unexpected SEEK_HOLE={hole}",
        );
        assert_eq!(
            unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) },
            17,
            "mode {mode:#o}: seeking extent_fd moved fd's shared cursor",
        );
        assert!(
            hole < 2 * 1024 * 1024,
            "mode {mode:#o}: expected sparse hole before 2 MiB, got {hole}",
        );
        let next =
            carrick_portable::lseek_sparse(extent_fd, hole, carrick_portable::SparseSeek::Data);
        assert_eq!(
            next, -1,
            "mode {mode:#o}: expected ENXIO after single populated extent, got {next}",
        );
        assert_eq!(carrick_portable::errno(), libc::ENXIO);
        assert_eq!(unsafe { libc::lseek(fd, 0, libc::SEEK_CUR) }, 17);
    }
}
