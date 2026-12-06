# VFS copy-on-write upper over the immutable image cache (#3573)

Status: accepted as the phase 2 plan by director review on 2026-12-03 (phase 1
of 2; no implementation lands in this round). Contract: `kernel.vfs.cow-upper`
(`conformance-contracts/contracts/vfs-cow-upper.toml`).

## Summary

**Owner decision, 2026-12-03:** the per-run rootfs is a Carrick VFS
copy-on-write upper over the shared, immutable, digest-keyed image cache.
Carrick does not mount host overlayfs, and it does not reflink the image now
and defer the problem.

**Most of this layer already exists.** On macOS it is the default today.
`CARRICK_FS_CACHED_LOWER` binds the published cache entry as an immutable
`RootFs` lower, gives the run a sparse `HostFsBackend` upper, and routes every
guest filesystem call through the layered `RootFsVfs`. That path already does
copy-up on write, whiteouts, an opaque-directory filter and readdir merge.
Linux, FreeBSD and NetBSD are hard-wired off
(`crates/carrick-runtime/src/execute.rs:136-150`). Linux and FreeBSD fall into
the per-file replication in `layer_cache::replicate_tree`, which is the source
of the 418k host syscalls per `go version` on ext4 measured in #3546.
`replicate_tree` is `cfg(linux, freebsd)` (`layer_cache.rs:340`). On NetBSD,
`clone_children_into` returns `Unsupported` (`:310`), and every run does a
full tar extraction instead.

**The existing layered root is also not correct yet.** With it enabled on
Linux at the `f2fbd58a2` baseline, the contract probe found lost metadata
changes, `EROFS` and `ENOENT` answers, and **data loss on a lower-directory
rename** (#3577; subsequently fixed on `main` in PR #3583 on 2026-12-04 to
return `EXDEV` and close the error-path leak). PR #3600 (landed 2026-12-04)
then unified lower-file copy-up under `RootFsVfs::copy_up_lower_entry` and
added `DentryCache::record_origin_inode` for open-for-write, rename, exchange
and hard link. Remaining layered-root gaps are witnessed live on current
`origin/main` by the x86 KVM binding (`serial_host_root_vfs_cow_upper_semantics`);
macOS uses the layered root by default and has not yet been probed on HVF.

Phase 2 is therefore not a new mechanism. It has four parts:

- turn the existing layered root on for every host;
- close the semantic gaps the contract shows by extending the existing
  `copy_up_lower_entry` owner and `DentryCache::record_origin_inode` map:
  metadata copy-up (`chmod`, `chown`, `truncate`, `utimensat`, `setxattr`,
  `removexattr`), merged-directory `st_ino` and `nlink = 1`, a descriptor
  opened before copy-up, `O_TMPFILE`, scratch-volume `statfs`, and streaming
  host-to-host copy-up;
- replace the copy currently held inside `with_namespace_batch` with
  `CopyUpTable`'s Busy, enrol, probe-once, rerun protocol (#3606);
- delete the per-run copy path.

This follows "fix in shared layers; move code, never copy it".

## Existing-mechanism inventory

The inventory was refreshed against `origin/main` (`fc10da7ec`) and read from
Carrick sources only. Historical startup measurements below cite `f2fbd58a2`
explicitly where they were taken.

### Extraction cache (the lower)

| What | Where |
|---|---|
| Content-addressed layer blobs `blobs/sha256/<hex>` | `crates/carrick-image/src/lib.rs:18`, `:941` |
| Cache dir `.carrick-layer-cache`, beside the per-run scratch dirs | `crates/carrick-vfs/src/layer_cache.rs:32` |
| `CACHE_FORMAT_VERSION`, mixed into the key | `layer_cache.rs:35` |
| `acquire_immutable_entry`, which returns the published entry, "IMMUTABLE lower authority" | `layer_cache.rs:44` |
| `stack_key`: SHA-256 over the format version and each layer's (digest file name, length) | `layer_cache.rs:196` |
| `build_cache_entry`: extract into `.building-<pid>-<ns>`, then an atomic rename publishes it, and the loser of a race reuses the winner's entry | `layer_cache.rs:218` |
| `CLEAN_META_MARKER`, a positive "no `user.carrick.mode` xattrs" marker | `layer_cache.rs:107` |
| OCI whiteouts (`.wh.`, `.wh..wh..opq`) applied at extraction | `crates/carrick-vfs/src/rootfs.rs:99-100` |
| `RootFs::from_immutable_host_dir`, a lower with no mutation methods | `rootfs.rs:1295` |
| `RootFs::open_file_readonly` and `HostFsBackend::open_immutable_file_readonly` | `rootfs.rs:1476`, `crates/carrick-vfs/src/fs_backend/host.rs:2855` |

The cache is immutable only by convention. Nothing makes it read-only, and
nothing evicts cache entries or sweeps a stale `.building-*` directory.

### Per-run copy path (what phase 2 deletes)

Call chain from `carrick run`:

1. `crates/carrick-cli/src/commands.rs:142` (`Commands::Run`) calls
   `Runtime::execute_on` (`:344`).
2. `crates/carrick-runtime/src/prepare.rs:2128` (`execute_on`) calls
   `prepare_on` (`:2141`), then `prepare_with_lease` (`:2157`), then
   `prepare_host_backend` (`:1916`).
3. `prepare_host_backend` creates the backend with `HostFsBackend::new`,
   `attach_or_create` or `attach` (`prepare.rs:1937`). It then calls
   `prepare_host_root` (`execute.rs:112`).
4. `prepare_host_root` takes the `CachedLower` branch only when
   `cached_lower_enabled` (`execute.rs:136`) is true, which is macOS only.
   Otherwise it calls `HostFsBackend::extract_layers` (`host.rs:3674`), which
   tries three things in order:
   - `CARRICK_FS_OVERLAY` (see below);
   - `layer_cache::try_seed_scratch` (`layer_cache.rs:68`), which calls
     `clone_children_into` (`:271`);
   - `rootfs::extract_layer_paths_to_dir` (`rootfs.rs:315`).
5. On Linux and FreeBSD, `clone_children_into` calls `replicate_tree`
   (`layer_cache.rs:341`). Per file and directory it does `set_permissions`,
   `hard_link` for a repeated (dev, ino), and `reflink_or_copy_file` (`:405`).
   That tries `FICLONE`, then `copy_file_range_whole` (`:463`), then a byte
   copy. It also calls `copy_user_xattrs` (`:500` on Linux, `:592` on
   FreeBSD). On macOS, `clonefile` clones each top-level child.
6. Teardown runs in `Drop for HostFsBackend` (`host.rs:661`).
   `defer_remove_tree` (`:714`) renames the tree into `.carrick-trash` in
   O(1) and hands it to a background worker (`enqueue_scratch_cleanup`,
   `:1151`), which unlinks every file. That is the 29,631 `unlink` calls in
   the baseline.

### `CARRICK_FS_OVERLAY`

- `overlay_enabled` (`host.rs:591`) is Linux only and opt-in.
- `extract_layers` (`host.rs:3674`) calls `layer_cache::overlay_seed_scratch`
  (`layer_cache.rs:128`), which calls `mount_overlay` (`:164`). That mounts
  `mount("overlay", lowerdir=<cache entry>, upperdir, workdir, userxattr)`.
- On `EPERM`, the usual result for an unprivileged user, it removes
  `merged`, `work` and `upper` and falls through to the copy. #3546 measured
  this.
- The owner rejected both host-overlay routes: the mount broker, and a
  rootless user namespace. The user namespace gave a wrong guest-visible
  `/etc/passwd` owner, `65534:65534`. Phase 2 deletes this path.

### VFS path walk, dentries, copy-up owner and origin-inode map

- `RootFsVfs` (`crates/carrick-vfs/src/vfs/rootfs.rs:67`; the module doc at
  `:1-40` is the overlay theory of operation) owns the immutable lower
  `rootfs: Option<RootFs>`, the upper `overlay: Box<dyn FsBackend>`, the
  `dentry_cache` and the `namespace_mutations` coordinator.
- The dispatcher installs the lower with `SyscallDispatcher::set_rootfs_layer`
  (`crates/carrick-kernel/src/dispatch/dispatcher.rs:538`). The call site is
  `prepare.rs:2022`, and the ARM and x86 KVM dispatchers share it.
- The host walk opens one `O_NOFOLLOW|O_DIRECTORY` component at a time
  (`host_openat!`, `host.rs:178`). The functions are `dir_fd_for` (`:1744`),
  `resolve_parent_nofollow` (`:2728`) and `resolve_following` (`:3816`).
  Symlinks are re-rooted under the guest root, and containment is checked by
  `fd_contained_under` (`:547`).
- The sparse-upper fast miss (`enable_sparse_upper_fast_miss`, `host.rs:1559`)
  is one host lookup that proves an entry is absent from a never-published
  upper.
- The immutable-lower fast open is `try_immutable_lower_absolute_open`
  (`crates/carrick-kernel/src/dispatch/fs/open.rs:1064`, contract
  `kernel.vfs.immutable-lower-open`). It is gated by `CARRICK_FS_TRUSTED_LANE`
  (`open.rs:16`), not by a macOS `cfg`. It is reachable only with a cached
  lower, so in practice it is macOS-only today.
- `DentryCache` (`crates/carrick-vfs/src/vfs/dentry.rs:221`; the coherence
  model is at `:1-38`) keys dentries by (parent, name) and inodes by host
  (dev, ino).
- Namespace admission is `NamespaceMutationCoordinator`
  (`crates/carrick-vfs/src/vfs/namespace_mutation.rs:11`). It reserves the
  parent set; a conflicting reservation waits on a host `parking_lot::Condvar`.
- **Existing copy-up owner (landed in PR #3600):**
  `RootFsVfs::copy_up_lower_entry` (`crates/carrick-vfs/src/vfs/rootfs.rs:2035`)
  and `RootFsVfs::copy_up_lower_entry_admitted` (`rootfs.rs:2041`) are the
  neutral copy-up owner today. Their callers are:
  - `open_for_dispatch_inner` (`rootfs.rs:1654`, open for write or `O_TRUNC`);
  - `link` (`rootfs.rs:831`);
  - `rename_with_flags_and_publish` (`rootfs.rs:1819`);
  - `exchange_with_flags_and_publish` (`rootfs.rs:2169`, `:2173`).
  There is also `RootFsVfs::copy_up_lower_for_verified_reopen_truncate`
  (`rootfs.rs:1375`, called by `/proc/self/fd/N` `O_RDONLY|O_TRUNC` reopen at
  `crates/carrick-kernel/src/dispatch/fs/proc_synthetic.rs:931`).
  `FsBackend::create_file_from_rootfs` (`crates/carrick-vfs/src/fs_backend.rs:728`)
  is only the backend leaf that `copy_up_lower_entry_admitted` calls:
  - On `HostFsBackend` (`host.rs:5746`), `create_file_from_rootfs` copies the
    whole lower file into a `Vec<u8>` in memory (`rootfs.read_shared` +
    `set_file_contents` + `set_mode`): it neither streams nor reflinks.
  - On `MemoryFsBackend` (`crates/carrick-vfs/src/fs_backend/memory.rs:362`),
    `create_file_from_rootfs` inserts a zero-copy `SharedFileObject` holding
    the archive's `Arc<[u8]>`, and subsequent small writes flush only the dirty
    range via `RootFsVfs::write_file_range` (`rootfs.rs:1158`) ->
    `FsBackend::write_file_range` (`memory.rs:443`, `host.rs:5757`). The
    existing witness `small_write_to_large_rootfs_file_does_not_copy_up_whole_file`
    (`crates/carrick-kernel/tests/integration/syscall_fs_open.rs:2585`) pins
    that partial-copy behaviour: a 1-byte write to a 4 MiB archive file must
    not rewrite the whole file. Phase 2's host-to-host streaming replaces only
    `HostFsBackend::create_file_from_rootfs` and keeps `MemoryFsBackend`'s
    zero-copy `SharedFileObject` + `write_file_range` path (and
    `HostFsBackend::write_file_range`, used by `rw.rs` and
    `core_publication.rs`).
- **Existing copy-up admission:** `copy_up_lower_entry` and
  `copy_up_lower_entry_admitted` currently execute inside
  `with_namespace_batch(&[path], false, ...)`, holding the
  `NamespaceMutationCoordinator` `parking_lot::Condvar` reservation for the
  whole O(file) read and write (`rename` and `exchange` drop their two-parent
  topology reservation first and take a single-parent `[path]` batch around
  `copy_up_lower_entry`; open-for-write and `link` hold their enclosing batch).
  That O(file) hold is tracked for phase 2 in #3606.
- **Existing origin-inode map (landed in PR #3600 and `52f851451`):**
  `DentryCache::origin_inodes` (`OriginInodeMap`,
  `crates/carrick-vfs/src/vfs/dentry.rs:269`) with fast-path counter
  `origin_inode_count` (`:263`) maps copied-up upper host identities
  (`InodeIdentity`) and upper inode numbers to their original lower guest
  `st_ino`:
  - populated by `DentryCache::record_origin_inode(upper_id, lower_st.ino)`
    (`dentry.rs:485`, called from `copy_up_lower_entry_admitted` at
    `rootfs.rs:2114`);
  - evicted by `DentryCache::remove_origin_inode` (`dentry.rs:493`) on `unlink`
    (`rootfs.rs:2733`), `rmdir` (`rootfs.rs:2807`), and rename-over
    (`rootfs.rs:2000`);
  - queried via `has_origin_inodes`, `guest_ino_for_host`, and
    `guest_ino_for_upper_ino` (`dentry.rs:511-531`, forwarded on `RootFsVfs` at
    `rootfs.rs:402-424`) by `DentryCache::stat`/`fast_open` (`dentry.rs:2703`,
    `:2781`), `stat.rs` (`:202`, `:450`, `:569`), `open.rs` (`:1578`),
    `directory.rs` (`:410`), `exec_files.rs` (`:490`), and `proc_synthetic.rs`
    (`:618`, `:644`, `:685`). Open descriptions also pin `guest_ino`
    (`OpenDispatchResult::HostFile { guest_ino, .. }`, `rootfs.rs:1430-1440`)
    so held fds preserve their lower `st_ino` after unlink or rename-over.
  - Existing witnesses:
    `origin_inode_dropped_on_unlink_rename_over_and_whiteout_recreate_new_ino`
    (`rootfs.rs:4792`), `serial_host_root_renames_lower_file_and_keeps_inode`
    (`crates/carrick-vmm-kvm/tests/cpl0_initial_mm.rs:10669`), and
    `el1_lower_file_rename_three_cases`
    (`crates/carrick-embed/tests/el1_files.rs:880`).
- **Missing metadata copy-up sites today:** `truncate_path` (`rootfs.rs:886`),
  `set_mode` (`:910`), `set_owner` (`:923`), `set_times` (`:973`), `set_xattr`
  (`:1130`), and `remove_xattr` (`:1098`) still operate on `self.overlay`
  directly without calling `copy_up_lower_entry` (`remove_xattr` even falls
  back to `open_metadata_fd` + `fremovexattr`, which must never mutate the
  immutable lower).
- `st_ino` comes from the host inode when a real stat exists
  (`StatRecord::from_real`, `crates/carrick-kernel/src/dispatch/fd_table.rs:3678`),
  remapped through `DentryCache::origin_inodes` when present. Otherwise it is a
  path-identity hash (`inode_for_path`,
  `crates/carrick-kernel/src/dispatch/rootfs_helpers.rs:218`). `st_dev` is a
  constant 1 (`crates/carrick-syscall-abi/src/stat.rs:208`). `statfs` reports
  the overlay magic (`FsIdentity::Overlay`, `crates/carrick-vfs/src/vfs/mod.rs:244`,
  `:256`).
- Whiteouts in the sparse upper are `.carrick-whiteout.<sha256>` sidecar files
  (`host.rs:4607`, `host_whiteout_sidecar_rel`), plus the root marker
  `user.carrick.has_whiteouts` (`:4107`). The functions are
  `write_whiteout_normalized` (`:3247`), `clear_whiteout_normalized` (`:3232`)
  and `is_whiteouted_normalized` (`:3196`). The layered readdir merge is
  `vfs/rootfs.rs:2569` (`readdir`) and `:2595` (`readdir_bounded`). The rmdir
  emptiness check is `vfs/rootfs.rs:2749` (`rmdir`).

### Private-file grants and `PrivateFileVenue`

- `enum PrivateFileVenue { OwnerGrant, HostEager }` is at
  `crates/carrick-guest-arch/src/carrier_capabilities.rs:95`. It decides who
  supplies the pages of a `MAP_PRIVATE` file mapping: the owner's frame grant
  from the source file, or an eager host copy at mmap time.
- The provider traits are at
  `crates/carrick-kernel/src/dispatch/mem/el1_reservations/provider.rs:115`
  and `el1_reservations/carrier.rs:29`; `mm_authority.rs:1535` and
  `crates/carrick-aarch64/src/vmm.rs:109` wire the venue.
- `PrivateFileMapEntry` and `PrivateFileBacking { Description, LoadedImage }`
  are at `crates/carrick-kernel/src/dispatch/mem/backing.rs:178`, `:186`.
  `backing.rs:745-750` already states that the cache must never get a
  writable stage-2 view, "which would defeat the overlay's copy-up". A
  mapping of a lower file stays bound to the lower source.

### Where host files are opened

- Guest `openat` goes through `crates/carrick-kernel/src/dispatch/fs/open.rs:2289`,
  then `open_with_sink` (`:193`), then `RootFsVfs::open_for_dispatch`
  (`rootfs.rs:1342`).
- The host `openat` calls are `openat_for_guest` (`host.rs:2310`),
  `fast_open_for_guest` (`:2519`, macOS), `fast_create_for_guest` (`:2644`),
  `open_raw_fd_impl` (`:3287`), and `open_immutable_file_readonly` (lower,
  `:2855`). O_TMPFILE uses `open_anon_fd` (`host.rs:6623`), with
  materialization in `fs/directory.rs`.
- Ring-side requests (ARM EL1 and x86 CPL0) only stage `host_file` records
  (`crates/carrick-personality-linux/src/native_host_file.rs`,
  `crates/carrick-x86-cpl0/src/native_host_file.rs:6`). The carrier serves
  each record through the same dispatcher
  (`crates/carrick-kernel/src/dispatch/native_files.rs:370`; `Openat` at
  `:1849` calls `fs.open_with_sink`). Neither ring has its own dentry or stat
  cache. The crossing allowlist rows (`Openat`, `Getdents64`, `Statx`,
  `Statfs` and the xattr calls; `crates/carrick-personality-linux/src/crossing.rs:231`
  onward) need no change.
- Shared per-run open-file registries live on `FsState`
  (`crates/carrick-kernel/src/dispatch/fs/state.rs:141`), shared by `Arc`
  across forked dispatchers (following `executable_authorities` at `:160` and
  `classic_record_locks` at `:211`, which holds weak edges to live
  `FileDescription`s).

### Crash cleanup

- Each run holds a flock on `<scratch>/.carrick.lock` (`acquire_lockfile`,
  `host.rs:7619`).
- `HostFsBackend::new_in` takes `.carrick.sweep.lock` (`host.rs:1474`) and
  calls `sweep_orphans` (`:7655`), which calls `discover_orphans` (`:7672`).
  `discover_orphans` retires unlocked scratch trees and trash.
- The sweep never touches `.carrick-layer-cache`.

## Where the layer sits, and who owns copy-up

The guest sees a three-layer stack, from top to bottom:

```
 guest syscall (ARM EL1 / x86 CPL0 ring -> carrier -> SyscallDispatcher)
        |
 RootFsVfs  (carrick-vfs, ISA- and host-neutral)          <- the COW layer
   |-- upper: HostFsBackend on <scratch>/<run>  (sparse, private, writable)
   |-- lower: RootFs::from_immutable_host_dir(<cache>/<stack_key>)  (shared)
        |
 host crossings: openat/read/write/statx/getdents on the scratch volume
```

- **The layer is `RootFsVfs`.** It is neutral and already sits under both
  ISAs' dispatchers, so one change serves ARM, x86, HVF, KVM, bhyve and NVMM.
  The host backend stays a plain filesystem accessor. It learns nothing about
  layers beyond the whiteout and opaque markers it already stores.
- **Copy-up authority belongs to `RootFsVfs`, replacing the copy currently held
  under `with_namespace_batch`.** Phase 2 adds a `CopyUpTable` on `RootFsVfs`
  that **replaces** the O(file) copy currently run inside
  `with_namespace_batch(&[path], false, ...)` by `copy_up_lower_entry` and
  `copy_up_lower_entry_admitted` (#3606) — it does not sit beside a second
  namespace-batch copy path. The namespace batch stays short (only around
  parent-set validation and atomic publication); the streaming copy itself runs
  under a `CopyUpLease` outside `NamespaceMutationCoordinator`. `CopyUpTable`
  maps a lower `InodeIdentity` to one of three states:
  - `Absent`;
  - `InProgress { owner: CopyUpLease, waiters }`;
  - `Published { upper: InodeIdentity }`.

  A `CopyUpLease` is a sealed, non-`Clone` token. Only `CopyUpTable` constructs
  it, and dropping it without publishing returns the entry to `Absent` and
  wakes the waiters. `CopyUpTable` does **not** store a second origin-inode
  map: on publication it records `(upper_id, guest_ino)` in the existing
  `DentryCache::record_origin_inode` (`dentry.rs:485`), keeping
  `DentryCache::origin_inodes` as the single origin map.
- **The host copy is streamed host-to-host and is never staged in guest or
  carrier memory.** Phase 2 moves `reflink_or_copy_file` and its siblings out
  of `layer_cache.rs` into a shared `copy_up` module, so the code moves rather
  than being copied. Per host it uses `FICLONE`, then `copy_file_range`, then
  a bounded byte copy; on macOS it uses `clonefile`. The copy goes into
  `<upper>/.carrick-copyup.<n>` and an atomic `renameat` publishes it at the
  guest path. A crash never leaves a half-copied file under a guest name.
  `HostFsBackend::create_file_from_rootfs` (`host.rs:5746`, the whole-file
  buffer copy) is deleted. **Partial-copy invariant preserved:**
  `MemoryFsBackend::create_file_from_rootfs` (`memory.rs:362`) and
  `FsBackend::write_file_range` (`memory.rs:443`, `host.rs:5757`) stay intact
  so an in-memory archive `RootFs` keeps zero-copy `SharedFileObject` backing
  and dirty-range writeback (`small_write_to_large_rootfs_file_does_not_copy_up_whole_file`,
  `syscall_fs_open.rs:2585`).
- **Only copy-up triggers a copy.** Every trigger routes through the same
  `RootFsVfs` copy-up owner (`copy_up_lower_entry` / `CopyUpTable`):
  - `open` with `O_WRONLY`, `O_RDWR` or `O_TRUNC` on a lower regular file
    (already routed, plus `/proc/self/fd/N` `O_RDONLY|O_TRUNC` reopen);
  - `truncate` (`truncate_path`, phase 2);
  - `fchmodat`, `fchownat` and `utimensat` (`set_mode`, `set_owner`,
    `set_times`, phase 2);
  - `setxattr` and `removexattr` (phase 2; `remove_xattr` must copy up rather
    than falling back to `fremovexattr` on the lower fd);
  - `link` with a lower source (already routed);
  - `rename` and `renameat2(RENAME_EXCHANGE)` of a lower file (already routed).

  A metadata-only change copies the data too. That matches overlayfs without
  `metacopy`, and it means a later write never needs a second copy-up.
  `O_RDONLY`, `stat`, `readlink`, `getdents` and `mmap(PROT_READ)` never copy.

## Semantics: Docker (overlay2) behaviour and our choice

Oracle source: `crates/carrick-conformance-next/tests/fixtures/vfs-cow-upper`.
The committed output is verified on **native x86_64 Docker**: `overlay2`,
kernel 6.12.115 (`/sys/module/overlay/parameters/{redirect_dir,index,xino_auto,metacopy}`
all `N`), image index `python@sha256:5b5fe805…`. The native ARM64 bless is a
phase 2 task, produced on a hosted `ubuntu-24.04-arm` runner (not on
`carrick-m4`, where Docker must not run beside Carrick). If the ARM64 runner's
kernel or overlay module parameters disagree with a 2026-12-03 director ruling
(`EXDEV` on lower-directory rename, merged-directory `nlink = 1`,
scratch-volume `statfs`), the director ruling takes precedence. The x86 KVM
layered-root binding (`carrick-vmm-kvm::cpl0_initial_mm::serial_host_root_vfs_cow_upper_semantics`)
runs the same probe source against `RootFs::from_immutable_host_dir` +
`HostFsBackend` on current `origin/main`; the per-run-copy verdicts from
production `carrick run` are also recorded below.

| Row | Docker (overlay2) | Our choice |
|---|---|---|
| Copy-up on open-for-write and append | Write lands, content `13.8\ncow\n`, `st_ino` and `st_dev` unchanged | Same. Copy-up at the write-mode open. |
| Copy-up on chmod, chown, truncate, utimensat, setxattr | All succeed. Mode `100600`, owner `1:2`, exact nanosecond times, `user.*` xattr readable, `st_ino` unchanged. | Same. A metadata change copies data plus metadata; the guest mode and owner stay in the `user.carrick.*` xattrs as today. |
| A read-only descriptor opened **before** copy-up | `fstat` identity unchanged, and reads return the **new** bytes (6.12 overlayfs stacks file operations on the real file) | Match. At copy-up publish, `carrick-kernel` re-targets every live `OpenDescription` bound to that lower `InodeIdentity` via a weak-reference index on `FsState` (`crates/carrick-kernel/src/dispatch/fs/state.rs:141`, shared by `Arc` across forked dispatchers like `executable_authorities` and `classic_record_locks`, because `DentryCache` in `carrick-vfs` cannot depend on `carrick-kernel`'s `FileDescription`). Each re-target swaps the host fd under the description's own lock, preserving its offset. Descriptions are Carrick-owned, so this is an in-zone edit with no host-side trick (#3606). |
| `mmap` of a lower file, then a write through another fd | `MAP_SHARED` and `MAP_PRIVATE` views both keep the **lower** bytes; a path read sees the new bytes | Match. A mapping stays bound to the description it was made from, and copy-up never re-targets a mapping. On Linux hosts the lower fd backs the alias directly (`host_fd_can_back_shared_alias`, `backing.rs:759`); on Darwin/HVF the snapshot path (`backing.rs:745-751`) gives the same answer for a lower that cannot change. The x86 layered experiment already matches this row. |
| Unlink a lower file | `ENOENT` afterwards; recreating it gives a new inode with size 0 | Same: a sidecar whiteout, cleared by the create. |
| rmdir a lower directory, then mkdir | rmdir succeeds after the children are unlinked; the new directory lists empty (opaque) | Same: whiteout, then an opaque marker on the new upper directory. |
| rmdir a non-empty lower directory | `ENOTEMPTY` (39) | Same. The emptiness check counts merged entries minus whiteouts. |
| Rename a lower **file** (same directory, across directories, over a lower file) | Succeeds; `st_ino` and size unchanged; the source is `ENOENT` | Same: copy-up into the target, whiteout at the source, and the target name keeps the guest inode. |
| Rename a lower **directory** | **`EXDEV` (18)**; the source child still resolves (`rename_lower_dir_source_child_stat_errno=0`). This depends on the kernel: overlay `redirect_dir` is off on this host and by default | **Director ruling (2026-12-03): match Docker (`EXDEV`).** `mv`, Go's `os.Rename` callers, Python `shutil.move` and npm all fall back to copy and delete on `EXDEV`. No recursive copy-up (O(tree)). Implemented on every host in #3577 (PR #3583, landed 2026-12-04). Renaming an upper directory is `0`. |
| Hard link to a lower file | Succeeds; `nlink` 2 on both names; same `st_ino`, equal to the original lower inode; writes through the link show through the source | Same: copy-up the source, then a host `linkat` inside the upper, keeping the guest inode. |
| `st_dev` | One value for `/`, lower files and copied-up files | Already a constant (`stat.rs:208`). Keep it. |
| `st_ino` across copy-up | Stable (all layers on one fs, so overlay reports the lower inode) | Match; see the next section. |
| Directory `nlink` | 2 before; **1** once the directory is merged (after a mkdir in it) | **Director ruling (2026-12-03): match overlayfs (`1`).** Report 1 for a merged directory present in both layers. `find` treats 1 as "unknown" and is correct either way. It is a contract row. |
| readdir merge | Union of upper and lower, minus whiteouts, with correct `d_type`; no order is guaranteed | Same (`vfs/rootfs.rs:2569`). The probe sorts. Order is not pinned: Linux overlayfs order is cache-dependent, and nothing in Go, Python or Node depends on it. |
| `O_TMPFILE` in a lower directory and in `/tmp` | Works in both (overlayfs on kernel 6.6 and later) | Same: anonymous fd in the upper (`open_anon_fd`); `linkat` materializes it in the upper. |
| `statfs` | `f_type` `0x794c7630` (overlay); free blocks and inodes from the upper filesystem | `f_type` already matches. **Director ruling (2026-12-03):** report the scratch volume's real free blocks and inodes in phase 2, as Docker reports the upper's (`FsIdentity::Overlay::statfs` at `vfs/mod.rs:256-270` returns constants today: 1,048,576 blocks, half free). |
| setxattr namespace | `user.*` allowed | Same. `user.carrick.*` stays reserved and hidden, as today. |

## Keeping `st_ino` and `st_dev` stable

Go, Python and Node all compare inodes: Go's `os.SameFile`, Python's
`os.path.samefile` and `shutil` same-file checks, Node's `fs.realpath` cache
and module de-duplication, and the dpkg check at `rootfs_helpers.rs:218`.

**Existing mechanism (PR #3600 and `52f851451`, landed 2026-12-04).**
`DentryCache::origin_inodes` (`crates/carrick-vfs/src/vfs/dentry.rs:269`)
already maps copied-up upper host identities to their lower guest `st_ino` via
`DentryCache::record_origin_inode` (`dentry.rs:485`), evicts entries on
`unlink`, `rmdir` and rename-over (`remove_origin_inode`), and is consulted by
`stat`/`fstat`/`statx`/`readdir` and pinned on `OpenDescription::HostFile` for
held fds.

**Why the `f2fbd58a2` experiment saw `st_ino` move, and what still misses
`record_origin_inode` on current `origin/main` (`fc10da7ec`):**

- The Linux experiment below ran on `f2fbd58a2` (2026-12-03), **before** PR
  #3600 landed `record_origin_inode` and `copy_up_lower_entry`. On current
  `origin/main`, open-for-write, rename, exchange and hard-link copy-ups
  already populate `DentryCache::record_origin_inode` and `stat`/`fstat`
  already consult it.
- On current `origin/main`, `st_ino` still moves (or the call fails without
  copying up) on the paths that do not yet route through `copy_up_lower_entry`
  and `record_origin_inode`:
  - `truncate_path` (`rootfs.rs:886`), `set_mode` (`:910`), `set_owner`
    (`:923`), `set_times` (`:973`), `set_xattr` (`:1130`) and `remove_xattr`
    (`:1098`) do not copy up lower-only files yet;
  - merged-directory creation (materializing an upper directory over a lower
    directory on `mkdir` or child creation) does not call
    `record_origin_inode`, so `dir_ino_stable` is still `false`;
  - `OriginInodeMap` is in-memory only (not persisted for detached re-attach)
    and stores bare `u64` without a typed `GuestIno` high-bit collision tag.

**Phase 2 extends `DentryCache::record_origin_inode` (no second origin map):**

1. **The guest inode is minted from the lower identity once.** The guest
   `st_ino` of an image entry is its cache host inode. That value is stable
   across runs because the cache entry is immutable and published once.
2. **Every copy-up trigger and merged-directory materialization populates the
   existing `DentryCache::record_origin_inode`.** When `CopyUpTable` publishes
   an upper file — or when an upper directory is materialized over a lower
   directory — it records `(upper_id, lower_st.ino)` in `DentryCache::origin_inodes`
   (the single map already consulted by `DentryCache::stat`, `stat.rs`,
   `directory.rs`, `open.rs` and `exec_files.rs`, and evicted on unlink/rmdir/
   rename-over).
3. **Persistence only where the upper outlives the process.** A detached or
   managed container re-attaches its stable scratch (`attach_or_create`,
   `prepare.rs:1937`). There, copy-up also writes `user.carrick.origin` (the
   lower `stack_key` and host inode) on the upper file before the publishing
   rename, and attach re-populates `DentryCache::record_origin_inode` lazily on
   first stat. This mirrors overlayfs's `origin` xattr, written from its man
   page and documentation, without reading its source.
4. **Collisions.** An inode created in the upper could reuse a number that is
   also a lower inode, because the upper and the cache share a volume. Phase 2
   wraps `DentryCache::origin_inodes`'s values in a typed `GuestIno` domain and
   tags fresh (non-origin) upper inodes with a high bit (`1 << 63` OR'd with
   the upper host inode) so they never collide with lower inodes.
5. **`st_dev` stays the constant 1.** There is nothing new to do.

## Concurrency: two guest processes copying up the same file

Two live guest processes, A and B, open `/etc/debian_version` for writing at
the same time.

1. A's open resolves to a lower identity `L` and takes
   `CopyUpTable::begin(L)`, which returns `Owned(CopyUpLease)`. The table
   mutex covers only this state change; the copy runs outside it.
2. B's open resolves to `L` and gets `CopyUpBusy { holder: L, generation }`.
   **That is "not now", never an errno.** B's dispatch returns a retained
   operation modelled on `RetainedIpcLockOperation`
   (`crates/carrick-kernel/src/kernel/continuation/ipc_lock.rs:29`). The
   operation keeps the unchanged saved syscall and enrols the task on `L`'s
   release edge, which is the lease's drop or publish.

   The task then **releases its execution capacity**: it does not block the
   carrier thread on a `Condvar`. The existing namespace `Condvar` wait is
   acceptable only for the short parent-set reservation, never for a copy of
   O(file size).
3. A publishes: the rename into place, `DentryCache::record_origin_inode`,
   re-targeting of live `OpenDescription`s via `FsState`'s weak-reference index
   (#3606), and a wake of the waiters on `L`.
4. B **probes once**. It re-runs the same open, which now resolves to the
   upper entry and needs no copy-up. If A's lease was dropped without
   publishing (copy failed with `ENOSPC`), the entry is back to `Absent`, and
   B's rerun takes the lease itself and reports its own real error.

Only a broken invariant is fatal: a stale generation, a lease published for a
different `L`, or a published upper whose identity no longer matches. The
red-first witness is the rule's "Busy once, then success": two live guest
processes, with B's first attempt returning `CopyUpBusy`. Each process checks
the final content, and exactly one copy is made (a host-backend copy budget
of 1).

A write through A's new descriptor that races with B's read-only descriptor
opened before the copy-up is covered by the re-targeting in step 3. The
re-targeting holds each description's lock, so a read sees either the old fd
before the swap or the new fd after it, never a torn mix. A read can
complete against the old fd only if it took the description lock before the
publish, which is ordinary read-versus-write ordering.

## Crash and cleanup

- **Per-run upper.** It lives in the existing per-run scratch with
  `.carrick.lock`, so `sweep_orphans` reaps it after a crash with no change.
  Teardown is now O(files the guest wrote), not O(image), which removes the
  unlink storm.
- **Copy-up temporaries.** `.carrick-copyup.<n>` files are inside the upper.
  The sweep removes them with it. A live re-attach (detached container)
  unlinks stray temporaries on attach, before any guest lookup. They are never
  visible: the readdir merge hides the `.carrick-*` reserved prefix as it does
  today.
- **The cache entry.** Publication is already an atomic rename. Phase 2 adds:
  - a sweep of `.building-*` directories whose builder pid lock is unheld,
    under the existing sweep lock;
  - a read-only enforcement type: the lower is reachable only through
    `ImmutableLower`, which has no write, chmod or create constructor (types
    over comments);
  - a reference to the entry from each live run (a shared flock on
    `<entry>/.carrick.ref`), so a future cache GC can never remove a lower
    that a live or stopped container still uses. GC policy itself is a
    follow-up issue and is out of scope.
- **Crash during copy-up.** The guest name either still resolves to the lower,
  because the rename never happened, or to the complete upper copy. The table
  is in memory and dies with the run.

## Host differences

| Host | Lower | Copy-up primitive | Whiteout and metadata storage | Notes |
|---|---|---|---|---|
| macOS (APFS) | cache dir on the scratch volume | `clonefile` (O(1)) | sidecar whiteouts and `user.carrick.*` xattrs | Default today. #3577 was fixed in PR #3583; the remaining phase-2 gap fixes apply, and macOS needs its own run of the probe. |
| Linux ext4 | same | `copy_file_range` (in-kernel copy, O(size) for the first-written file only) | same; ext4 and xfs support `user.*` xattrs | The #3546 host; the 10x startup target |
| Linux btrfs and xfs (reflink) | same | `FICLONE` (O(1)) | same | |
| Linux tmpfs scratch | same | `copy_file_range` | `user.*` xattrs need kernel 6.6 or later; earlier kernels already fall back as today | |
| FreeBSD (UFS, ZFS) | same | `copy_file_range(2)` (13.0 and later), else a byte copy | `extattr` user namespace (`copy_user_xattrs`, `layer_cache.rs:592`) | |
| NetBSD (FFS) | same | bounded byte copy | sidecar whiteouts (no xattr needed); metadata xattrs where `extattr` is enabled, otherwise the existing fallback | |

Sidecar whiteouts mean no host needs `mknod` or `trusted.*`. No host needs
mount authority.

## Deletion plan for the per-run copy path

The layer comes in three steps. Each step is one PR, and each is red-first on
`kernel.vfs.cow-upper`.

1. **Enable**: `cached_lower_enabled` returns true on every host, keeping the
   exact `CARRICK_FS_CACHED_LOWER=0` opt-out. The step also:
   - un-gates the immutable-lower fast open and the stat cache from macOS
     where they are host-neutral;
   - replaces the `with_namespace_batch` copy-up with `CopyUpTable` (#3606),
     replaces `HostFsBackend::create_file_from_rootfs` with streaming/reflink
     copy-up (keeping `MemoryFsBackend`'s `SharedFileObject` +
     `write_file_range` partial-copy path), extends
     `DentryCache::record_origin_inode` to metadata copy-ups, merged
     directories, `GuestIno` tagging and re-attach persistence, and adds
     `FsState` open-description re-targeting;
   - un-ignores `serial_host_root_vfs_cow_upper_semantics` and brings every
     contract row to the blessed oracle on ARM and x86;
   - meets the startup budget: `strace -f -c go version` cut by more than 10x
     from the baseline below.
2. **Measure**: a paired, interleaved A/B against `CARRICK_FS_CACHED_LOWER=0`
   and against Docker on one ext4 host, for `go version` and `go-archive_tar`
   (target within 2x Docker), and for the CPython rows.
3. **Delete** what measures worse, in the same train once step 2 is green:
   - `layer_cache::try_seed_scratch`, `clone_children_into`, `replicate_tree`
     and the per-run use of `reflink_or_copy_file`, which moves to `copy_up`;
   - `overlay_seed_scratch`, `mount_overlay`, `overlay_enabled`,
     `CARRICK_FS_OVERLAY`, the `overlay_mount` unmount in `Drop`, and its
     authority-debt row (`scripts/migrate/authority-debt-ceilings.json`,
     `overlay_enabled::CARRICK_FS_OVERLAY`);
   - the image-run use of `HostRootLayout::Materialized` and
     `HostFsBackend::extract_layers`. `extract_layer_paths_to_dir` stays only
     as the cache-entry builder;
   - `HostFsBackend::create_file_from_rootfs`, the whole-file host buffer
     copy-up (retaining `MemoryFsBackend::create_file_from_rootfs` and
     `write_file_range` for in-memory archive roots);
   - finally the `CARRICK_FS_CACHED_LOWER=0` opt-out, after one release train
     with no regression ("no V2 beside V3").

   The attached exec overlay (`exec_overlay`, `prepare.rs:1922`) and managed
   detached containers keep their stable scratch as the upper, and bind the
   same cache entry as the lower.

## Startup-cost baseline and what the existing layer already buys

All runs below used the same x86 KVM worker on ext4 without reflink, with
the image cache warm. Each run held the host `gate` lease and was stamped
with `CARRICK_RUN_ID`. The release binary was built from main `f2fbd58a2`
(SHA-256 `200b71c4…37c7`). The experiment and the wall-clock pairs below used a
second binary: the same source plus the throwaway patch (SHA-256
`3f90c24e…`). Both arms of each pair ran that binary, selected by
`CARRICK_FS_CACHED_LOWER=0` or `=1`.

**Baseline (the per-run copy, current main).** A `strace -f -c` of
`carrick run golang:1.23 go version` printed `go version go1.23.12
linux/amd64` and exited 0. It made **419,174 host syscalls** in total. The
main contributors were:

| Syscall | Calls |
|---|---:|
| `statx` | 93,877 |
| `openat` | 62,849 |
| `ioctl` | 42,801 (28,391 errors; most likely the refused `FICLONE` per file) |
| `chmod` | 34,542 |
| `unlink` | 29,631 |
| `copy_file_range` | 28,082 |
| `close` | 62,838 |
| `llistxattr` | 32,809 |

This matches #3546's 417,891. A cold run, which also builds the cache entry,
made 1,299,970. The budget is **at most 41,917** (a cut of more than 10x)
for the warm run, with the same guest output.

**Experiment: the existing layered root, enabled on Linux.** This was a
throwaway local patch, not part of this PR: `cached_lower_enabled` returns
true for `CARRICK_FS_CACHED_LOWER=1`. The same `strace -f -c` run made
**17,545 host syscalls**, a 23.9x cut. The remainder is mostly carrier
`ioctl` calls (13,586 in total; the run loop is the likely caller, but this
breakdown does not separate them). `futex` waits account for most of the time,
not of the count. Neither is per-file work.

Five interleaved wall-clock pairs on one host:

| Arm | Wall time per run |
|---|---|
| Copy | 2.80, 2.85, 2.67, 2.69, 2.80 s |
| Layered | 0.86, 0.78 (exit 125, #3249), 0.64, 0.58, 0.64 s |

That **suggests** a 4x faster startup; it is not a quiet-host performance
claim. Two things follow from it:

- The mechanism the owner chose already exists, and it meets the syscall
  budget with no new layer.
- On the `f2fbd58a2` baseline (2026-12-03, before PR #3583 and PR #3600), the
  layered root failed metadata copy-ups, whiteout recreate, inode stability on
  write/rename/link, pre-open descriptor reads, merged directory `nlink` and
  `st_ino`, `O_TMPFILE` (#3575), and lower-directory rename (#3577). PR #3583
  (2026-12-04) fixed lower-directory rename (`EXDEV`, source children intact)
  and PR #3600 (2026-12-04) fixed whiteout recreate and `st_ino` stability on
  open-for-write, rename and hard link. Separately, the faster startup exposed
  the x86 teardown death tracked in #3249: it hit 3 of 8 sequential runs, plus
  layered pair 2 above.

**Executable x86 KVM layered-root red witness on current `origin/main` (`fc10da7ec`).**
Running the committed x86 KVM binding (`carrick-vmm-kvm::cpl0_initial_mm::serial_host_root_vfs_cow_upper_semantics`,
immutable host lower + `HostFsBackend` upper) exits 101 in 0.77 s and witnesses
the exact 14 remaining red rows against the native x86_64 Docker oracle:

| Row | Native x86_64 Docker (`overlay2`) | Carrick x86 KVM layered root (`fc10da7ec`) | Phase 2 work item |
|---|---|---|---|
| `copyup_write_prefd_content` | `13.8\ncow\n` | `13.8\n` | `FsState` open-description re-targeting (#3606) |
| `copyup_chmod_mode` | `100600` | `100644` | Copy-up in `RootFsVfs::set_mode` |
| `copyup_chown_owner` | `1:2` | `0:0` | Copy-up in `RootFsVfs::set_owner` |
| `copyup_truncate_errno` / `_content` | `0`, `Debian` | `30` (`EROFS`), `Debian GNU/Linux 13\n` | Copy-up in `RootFsVfs::truncate_path` |
| `copyup_utimens_times` | `1000000000.123456789,1200000000.987654321` | current mtime | Copy-up in `RootFsVfs::set_times` |
| `copyup_setxattr_errno` / `copyup_getxattr` | `0`, `v1` | `2` (`ENOENT`), `errno:61` (`ENODATA`) | Copy-up in `RootFsVfs::set_xattr` (and `remove_xattr`) |
| `dir_nlink_after_mkdir` | `1` | `3` | Report `st_nlink = 1` for merged directories (2026-12-03 ruling) |
| `dir_ino_stable` | `true` | `false` | Call `DentryCache::record_origin_inode` when materializing a lower directory |
| `tmpfile__usr_share_base-files_errno` / `_write_errno` | `0`, `0` | `20` (`ENOTDIR`), omitted | `O_TMPFILE` (#3575) |
| `tmpfile__tmp_errno` / `_write_errno` | `0`, `0` | `20` (`ENOTDIR`), omitted | `O_TMPFILE` (#3575) |

Every other row — including `copyup_write_ino_stable`, `whiteout_recreate_new_ino`,
`readdir_merge`, `rename_lower_file_ino_stable`, `rename_lower_dir_*` (`EXDEV`,
children intact), `hardlink_lower_ino_stable`, `mmap_*_after_copyup` and
`statfs_root_type` — already matches native x86_64 Docker on `fc10da7ec`.

**What is not probed yet.** The macOS HVF default (the same layered root) and
the ARM signed case (`carrick-conformance-next::vfs_cow_upper::case_vfs_cow_upper_semantics`)
have not run because this worker has no Mac. That ARM case now asserts the
director-ruled rows and every oracle row before its `status == "blessed"` check,
so it also goes red on semantic row failures independently of the pending
`ubuntu-24.04-arm` bless.

## Carrick today (the per-run copy), against the native x86_64 Docker oracle

The same probe source ran through production `carrick run` on x86 KVM (Linux
default per-run copy). It matches all rows except these:

| Row | Docker overlay2 | Carrick today | Why |
|---|---|---|---|
| `whiteout_recreate_new_ino` | true | false | The per-run file is really deleted, and ext4 reuses its inode |
| `dir_nlink_after_mkdir` | 1 | 3 | A real directory |
| `rename_lower_dir_errno`, `rename_lower_dir_child_stat_errno`, `rename_lower_dir_source_child_stat_errno` | 18, 2, 0 (`EXDEV`, source intact) | 0, 0, 2 (moved) | A real directory |
| `tmpfile_*_errno` | 0 | 20 (`ENOTDIR`) | A pre-existing O_TMPFILE gap (#3575) |
| `mmap_{shared,private}_after_copyup` | lower bytes | new bytes | The write lands in the same host inode |

The per-run copy already matches Docker for copy-up on write and metadata,
whiteouts, opaque directories, the readdir merge, file renames, hard links,
inode and device stability, and `statfs`. Phase 2 must keep all of those.

## Director rulings and phase 2 sequencing (2026-12-03)

The director accepted this design on 2026-12-03 as the phase 2 plan with three
rulings:

1. **Lower-directory rename gives `EXDEV`, matching Docker overlay2.** Callers
   fall back to copy and delete. No recursive copy-up. Implemented on every
   host in #3577 (PR #3583, landed 2026-12-04).
2. **`nlink` of a merged directory is `1`, matching overlayfs.** It is a
   contract row.
3. **`statfs` reports the scratch volume's real free blocks and inodes**
   (phase 2).

**Sequencing and phase 2 acceptance** (#3573, #3574):

- Phase 2 starts after #3577 (PR #3583, landed 2026-12-04, fixing the
  error-path leak and `EXDEV` in `rename_with_flags_and_publish`) and PR #3600
  (landed 2026-12-04, unifying `copy_up_lower_entry` and adding
  `DentryCache::record_origin_inode`), and builds on top of them (#3606 tracks
  `CopyUpTable` contention and descriptor re-targeting).
- The native ARM64 Docker oracle bless is a phase 2 task, produced on a hosted
  `ubuntu-24.04-arm` runner (not on `carrick-m4`, where Docker must not run
  beside Carrick).
- Phase 2 acceptance requires:
  - `kernel.vfs.cow-upper` green on ARM and x86;
  - `go version` makes fewer than 42k host syscalls on Linux ext4 (baseline
    419,174);
  - `go-archive_tar` startup within 2x Docker, by a paired, interleaved A/B;
  - `replicate_tree` deleted;
  - `CARRICK_FS_CACHED_LOWER=0` kept as the exact opt-out until it can be
    deleted.
