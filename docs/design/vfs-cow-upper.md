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
rename** (#3577; subsequently fixed on `main` on 2026-12-04 to return `EXDEV`
and close the error-path leak). macOS uses it by default and has not been
probed (see the Carrick verdicts below).

Phase 2 is therefore not a new mechanism. It has four parts:

- turn the existing layered root on for every host;
- close the semantic gaps the contract shows: `st_ino` across copy-up, a
  descriptor opened before copy-up, directory rename, directory `nlink`, and
  streaming copy-up;
- give copy-up one owner with a Busy, enrol, rerun protocol;
- delete the per-run copy path.

This follows "fix in shared layers; move code, never copy it".

## Existing-mechanism inventory

The inventory was checked with `grep -n` on `f2fbd58a2` and read from Carrick
sources only.

### Extraction cache (the lower)

| What | Where |
|---|---|
| Content-addressed layer blobs `blobs/sha256/<hex>` | `crates/carrick-image/src/lib.rs:18`, `:164` |
| Cache dir `.carrick-layer-cache`, beside the per-run scratch dirs | `crates/carrick-vfs/src/layer_cache.rs:32` |
| `CACHE_FORMAT_VERSION`, mixed into the key | `layer_cache.rs:35` |
| `acquire_immutable_entry`, which returns the published entry, "IMMUTABLE lower authority" | `layer_cache.rs:44` |
| `stack_key`: SHA-256 over the format version and each layer's (digest file name, length) | `layer_cache.rs:196` |
| `build_cache_entry`: extract into `.building-<pid>-<ns>`, then an atomic rename publishes it, and the loser of a race reuses the winner's entry | `layer_cache.rs:218` |
| `CLEAN_META_MARKER`, a positive "no `user.carrick.mode` xattrs" marker | `layer_cache.rs:107` |
| OCI whiteouts (`.wh.`, `.wh..wh..opq`) applied at extraction | `crates/carrick-vfs/src/rootfs.rs:99-100`, `:715`, `:1187-1199` |
| `RootFs::from_immutable_host_dir`, a lower with no mutation methods | `rootfs.rs:1295` |
| `RootFs::open_immutable_file_readonly` and `HostFsBackend::open_immutable_file_readonly` | `rootfs.rs:1486`, `crates/carrick-vfs/src/fs_backend/host.rs:2854` |

The cache is immutable only by convention. Nothing makes it read-only, and
nothing evicts cache entries or sweeps a stale `.building-*` directory.

### Per-run copy path (what phase 2 deletes)

Call chain from `carrick run`:

1. `crates/carrick-cli/src/commands.rs:142` (`Commands::Run`) calls
   `Runtime::execute_on`.
2. `crates/carrick-runtime/src/prepare.rs:1783` `execute_on` calls
   `prepare_on` (`:1796`), then `prepare_with_lease` (`:1812`), then
   `prepare_host_backend` (`:1571`).
3. `prepare_host_backend` creates the backend with `HostFsBackend::new`,
   `attach_or_create` or `attach` (`prepare.rs:1587-1597`). It then calls
   `prepare_host_root` (`execute.rs:112`).
4. `prepare_host_root` takes the `CachedLower` branch only when
   `cached_lower_enabled` (`execute.rs:136`) is true, which is macOS only.
   Otherwise it calls `HostFsBackend::extract_layers` (`host.rs:3668`), which
   tries three things in order:
   - `CARRICK_FS_OVERLAY` (see below);
   - `layer_cache::try_seed_scratch` (`layer_cache.rs:68`), which calls
     `clone_children_into` (`:271`);
   - `rootfs::extract_layer_paths_to_dir` (`rootfs.rs:315`).
5. On Linux and FreeBSD, `clone_children_into` calls `replicate_tree`
   (`layer_cache.rs:341`). Per file and directory it does `set_permissions`
   (`:378`, `:395`), `hard_link` for a repeated (dev, ino) (`:387`), and
   `reflink_or_copy_file` (`:405`). That tries `FICLONE` (`:420-423`), then
   `copy_file_range_whole` (`:463`), then a byte copy. It also calls
   `copy_user_xattrs` (`:500` on Linux, `:592` on FreeBSD). On macOS,
   `clonefile` (`:692`) clones each top-level child.
6. Teardown runs in `Drop for HostFsBackend` (`host.rs:661`).
   `defer_remove_tree` (`:714`) renames the tree into `.carrick-trash` in
   O(1) and hands it to a background worker (`enqueue_scratch_cleanup`,
   `:1151`), which unlinks every file. That is the 29,631 `unlink` calls in
   the baseline.

### `CARRICK_FS_OVERLAY`

- `overlay_enabled` (`host.rs:591`) is Linux only and opt-in.
- `extract_layers` (`host.rs:3672-3706`) calls `layer_cache::overlay_seed_scratch`
  (`layer_cache.rs:128`), which calls `mount_overlay` (`:164`). That mounts
  `mount("overlay", lowerdir=<cache entry>, upperdir, workdir, userxattr)`.
- On `EPERM`, the usual result for an unprivileged user, it removes
  `merged`, `work` and `upper` and falls through to the copy. #3546 measured
  this.
- The owner rejected both host-overlay routes: the mount broker, and a
  rootless user namespace. The user namespace gave a wrong guest-visible
  `/etc/passwd` owner, `65534:65534`. Phase 2 deletes this path.

### VFS path walk, dentries and inodes

- `RootFsVfs` (`crates/carrick-vfs/src/vfs/rootfs.rs:67`; the module doc at
  `:1-40` is the overlay theory of operation) owns the immutable lower
  `rootfs: Option<RootFs>`, the upper `overlay: Box<dyn FsBackend>`, the
  `dentry_cache` and the `namespace_mutations` coordinator.
- The dispatcher installs the lower with `SyscallDispatcher::set_rootfs_layer`
  (`crates/carrick-kernel/src/dispatch/dispatcher.rs:538`). The call site is
  `prepare.rs:1676-1677`, and the ARM and x86 KVM dispatchers share it.
- The host walk opens one `O_NOFOLLOW|O_DIRECTORY` component at a time
  (`host_openat!`, `host.rs:178`). The functions are `dir_fd_for` (`:1744`),
  `resolve_parent_nofollow` (`:2727`) and `resolve_following` (`:3810`).
  Symlinks are re-rooted under the guest root, and containment is checked by
  `fd_contained_under` (`:547`).
- The sparse-upper fast miss (`enable_sparse_upper_fast_miss`, `host.rs:1559`;
  the proof is at `:3143-3160`) is one host lookup that proves an entry is
  absent from a never-published upper.
- The immutable-lower fast open is `try_immutable_lower_absolute_open`
  (`crates/carrick-kernel/src/dispatch/fs/open.rs:1059`, contract
  `kernel.vfs.immutable-lower-open`). It is gated by `CARRICK_FS_TRUSTED_LANE`
  (`open.rs:19`), not by a macOS `cfg`. It is reachable only with a cached
  lower, so in practice it is macOS-only today.
- `DentryCache` (`crates/carrick-vfs/src/vfs/dentry.rs:221`; the coherence
  model is at `:1-38`) keys dentries by (parent, name) and inodes by host
  (dev, ino).
- Namespace admission is `NamespaceMutationCoordinator`
  (`crates/carrick-vfs/src/vfs/namespace_mutation.rs:11`). It reserves the
  parent set; a conflicting reservation waits on a host `Condvar`.
- Copy-up today is `create_file_from_rootfs` (`host.rs:5740`). It is called
  from `crates/carrick-vfs/src/vfs/rootfs.rs:1600` (open for write) and on
  rename and link (`vfs/rootfs.rs:799`). It
  reads the whole lower file into memory and then calls `set_file_contents`
  and `set_mode`: it neither streams nor reflinks.
- `st_ino` comes from the host inode when a real stat exists
  (`StatRecord::from_real`, `crates/carrick-kernel/src/dispatch/fd_table.rs:3643`).
  Otherwise it is a path-identity hash (`inode_for_path`,
  `crates/carrick-kernel/src/dispatch/rootfs_helpers.rs:218`). `st_dev` is a
  constant 1 (`crates/carrick-syscall-abi/src/stat.rs:208`). `statfs` reports
  the overlay magic (`FsIdentity::Overlay`, `crates/carrick-vfs/src/vfs/mod.rs:242`,
  `:256-270`).
- Whiteouts in the sparse upper are `.carrick-whiteout.<sha256>` sidecar files
  (`host.rs:4570`, `host_whiteout_sidecar_rel` `:4601`), plus the root marker
  `user.carrick.has_whiteouts` (`:4101`). The functions are
  `write_whiteout_normalized` (`:3246`), `clear_whiteout_normalized` (`:3231`)
  and `is_whiteouted_normalized` (`:3195`). The layered readdir merge is
  `vfs/rootfs.rs:2312` (`readdir`) and `:2338` (`readdir_bounded`). The rmdir
  emptiness check is `vfs/rootfs.rs:2499`.

### Private-file grants and `PrivateFileVenue`

- `enum PrivateFileVenue { OwnerGrant, HostEager }` is at
  `crates/carrick-guest-mem/src/prepared.rs:42`. It decides who supplies the
  pages of a `MAP_PRIVATE` file mapping: the owner's frame grant from the
  source file, or an eager host copy at mmap time.
- The provider trait is at
  `crates/carrick-kernel/src/dispatch/mem/el1_reservations/provider.rs:121`
  and `el1_reservations/carrier.rs:41`. The implementations are
  `crates/carrick-kernel/src/dispatch/mm_authority.rs:1535`,
  `crates/carrick-runtime/src/vcpu_loop/thread_lifecycle.rs:49` and
  `crates/carrick-aarch64/src/persistent.rs:322`.
- `PrivateFileMapEntry` and `PrivateFileBacking { Description, LoadedImage }`
  are at `crates/carrick-kernel/src/dispatch/mem/backing.rs:178`, `:186`.
  `backing.rs:745-750` already states that the cache must never get a
  writable stage-2 view, "which would defeat the overlay's copy-up". A
  mapping of a lower file stays bound to the lower source.

### Where host files are opened

- Guest `openat` goes through `crates/carrick-kernel/src/dispatch/fs/open.rs:2480`,
  then `open_with_sink` (`:193`), then `RootFsVfs::open_for_dispatch`
  (`rootfs.rs:1310`).
- The host `openat` calls are `openat_for_guest` (`host.rs:2310`),
  `fast_open_for_guest` (`:2519`, macOS), `fast_create_for_guest` (`:2644`),
  `open_raw_fd_impl` (`:3286`), and `open_immutable_file_readonly` (lower,
  `:2854`). O_TMPFILE uses `open_anon_fd` (`host.rs:6616`), with
  materialization in `fs/directory.rs:474`, `:1346`.
- Ring-side requests (ARM EL1 and x86 CPL0) only stage `host_file` records
  (`crates/carrick-personality-linux/src/native_host_file.rs`,
  `crates/carrick-x86-cpl0/src/native_host_file.rs:6`). The carrier serves
  each record through the same dispatcher
  (`crates/carrick-kernel/src/dispatch/native_files.rs:370`; `Openat` at
  `:1847` calls `fs.open_with_sink`). Neither ring has its own dentry or stat
  cache. The crossing allowlist rows (`Openat`, `Getdents64`, `Statx`,
  `Statfs` and the xattr calls; `crates/carrick-personality-linux/src/crossing.rs:194`
  onward) need no change.

### Crash cleanup

- Each run holds a flock on `<scratch>/.carrick.lock` (`acquire_lockfile`,
  `host.rs:7611`).
- `HostFsBackend::new_in` takes `.carrick.sweep.lock` (`host.rs:1474-1486`) and
  calls `sweep_orphans` (`:7647`), which calls `discover_orphans` (`:7664`).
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
- **Copy-up authority belongs to the per-run `RootFsVfs`, keyed by the lower
  entry's identity.** Phase 2 adds a `CopyUpTable` beside
  `NamespaceMutationCoordinator`. It maps a lower `InodeIdentity` to one of
  three states:
  - `Absent`;
  - `InProgress { owner: CopyUpLease, waiters }`;
  - `Published { upper: InodeIdentity, guest_ino }`.

  A `CopyUpLease` is a sealed, non-`Clone` token. Only the table constructs
  it, and dropping it without publishing returns the entry to `Absent` and
  wakes the waiters.
- **The copy is streamed host-to-host and is never staged in guest or carrier
  memory.** The copy moves `reflink_or_copy_file` and its siblings out of
  `layer_cache.rs` into a shared `copy_up` module, so the code moves rather
  than being copied. Per host it uses `FICLONE`, then `copy_file_range`, then
  a bounded byte copy; on macOS it uses `clonefile`. The copy goes into
  `<upper>/.carrick-copyup.<n>` and an atomic `renameat` publishes it at the
  guest path. A crash never leaves a half-copied file under a guest name.
  `create_file_from_rootfs`, the whole-file buffer at `host.rs:5740`, is
  deleted.
- **Only copy-up triggers a copy.** The triggers are:
  - `open` with `O_WRONLY`, `O_RDWR` or `O_TRUNC` on a lower regular file;
  - `truncate`;
  - `fchmodat`, `fchownat` and `utimensat`;
  - `setxattr` and `removexattr`;
  - `link` with a lower source;
  - `rename` of a lower file.

  A metadata-only change copies the data too. That matches overlayfs without
  `metacopy`, and it means a later write never needs a second copy-up.
  `O_RDONLY`, `stat`, `readlink`, `getdents` and `mmap(PROT_READ)` never copy.

## Semantics: Docker (overlay2) behaviour and our choice

Oracle source: `crates/carrick-conformance-next/tests/fixtures/vfs-cow-upper`.
The committed output is a **native x86_64 Docker** diagnostic: overlay2,
kernel 6.12.115, image index
`python@sha256:5b5fe805…`. The native ARM64 bless is a phase 2 task, produced
on a hosted `ubuntu-24.04-arm` runner (not on `carrick-m4`, where Docker must
not run beside Carrick). The "Carrick today" column is the x86 KVM run of the
same source, which uses the per-run copy, recorded in the PR.

| Row | Docker (overlay2) | Our choice |
|---|---|---|
| Copy-up on open-for-write and append | Write lands, content `13.8\ncow\n`, `st_ino` and `st_dev` unchanged | Same. Copy-up at the write-mode open. |
| Copy-up on chmod, chown, truncate, utimensat, setxattr | All succeed. Mode `100600`, owner `1:2`, exact nanosecond times, `user.*` xattr readable, `st_ino` unchanged. | Same. A metadata change copies data plus metadata; the guest mode and owner stay in the `user.carrick.*` xattrs as today. |
| A read-only descriptor opened **before** copy-up | `fstat` identity unchanged, and reads return the **new** bytes (6.12 overlayfs stacks file operations on the real file) | Match. At copy-up the table re-targets every open description of that lower identity, under the description's own lock, to the upper host fd, keeping each offset. Descriptions are Carrick-owned (`OpenDescription`), so this is an in-zone edit with no host-side trick. |
| `mmap` of a lower file, then a write through another fd | `MAP_SHARED` and `MAP_PRIVATE` views both keep the **lower** bytes; a path read sees the new bytes | Match. A mapping stays bound to the description it was made from, and copy-up never re-targets a mapping. On Linux hosts the lower fd backs the alias directly (`host_fd_can_back_shared_alias`, `backing.rs:759`); on Darwin/HVF the snapshot path (`backing.rs:745-751`) gives the same answer for a lower that cannot change. The x86 layered experiment already matches this row. |
| Unlink a lower file | `ENOENT` afterwards; recreating it gives a new inode with size 0 | Same: a sidecar whiteout, cleared by the create. |
| rmdir a lower directory, then mkdir | rmdir succeeds after the children are unlinked; the new directory lists empty (opaque) | Same: whiteout, then an opaque marker on the new upper directory. |
| rmdir a non-empty lower directory | `ENOTEMPTY` (39) | Same. The emptiness check counts merged entries minus whiteouts. |
| Rename a lower **file** (same directory, across directories, over a lower file) | Succeeds; `st_ino` and size unchanged; the source is `ENOENT` | Same: copy-up into the target, whiteout at the source, and the target name keeps the guest inode. |
| Rename a lower **directory** | **`EXDEV` (18)**; the source child still resolves (`rename_lower_dir_source_child_stat_errno=0`). This depends on the kernel: overlay `redirect_dir` is off on this host and by default | **Director ruling (2026-12-03): match Docker (`EXDEV`).** `mv`, Go's `os.Rename` callers, Python `shutil.move` and npm all fall back to copy and delete on `EXDEV`. No recursive copy-up (O(tree)). Implemented on every host in #3577 (landed 2026-12-04). Renaming an upper directory is `0`. |
| Hard link to a lower file | Succeeds; `nlink` 2 on both names; same `st_ino`, equal to the original lower inode; writes through the link show through the source | Same: copy-up the source, then a host `linkat` inside the upper, keeping the guest inode. |
| `st_dev` | One value for `/`, lower files and copied-up files | Already a constant (`stat.rs:208`). Keep it. |
| `st_ino` across copy-up | Stable (all layers on one fs, so overlay reports the lower inode) | Match; see the next section. |
| Directory `nlink` | 2 before; **1** once the directory is merged (after a mkdir in it) | **Director ruling (2026-12-03): match overlayfs (`1`).** Report 1 for a merged directory present in both layers. `find` treats 1 as "unknown" and is correct either way. It is a contract row. |
| readdir merge | Union of upper and lower, minus whiteouts, with correct `d_type`; no order is guaranteed | Same (`vfs/rootfs.rs:2312`). The probe sorts. Order is not pinned: Linux overlayfs order is cache-dependent, and nothing in Go, Python or Node depends on it. |
| `O_TMPFILE` in a lower directory and in `/tmp` | Works in both (overlayfs on kernel 6.6 and later) | Same: anonymous fd in the upper (`open_anon_fd`); `linkat` materializes it in the upper. |
| `statfs` | `f_type` `0x794c7630` (overlay); free blocks and inodes from the upper filesystem | `f_type` already matches. **Director ruling (2026-12-03):** report the scratch volume's real free blocks and inodes in phase 2, as Docker reports the upper's (`FsIdentity::Overlay::statfs` at `vfs/mod.rs:256-270` returns constants today: 1,048,576 blocks, half free). |
| setxattr namespace | `user.*` allowed | Same. `user.carrick.*` stays reserved and hidden, as today. |

## Keeping `st_ino` and `st_dev` stable

Today a lower file reports the cache entry's host inode. After a copy-up it
would report the upper's host inode, so inode numbers would move. Go, Python
and Node all compare inodes: Go's `os.SameFile`, Python's `os.path.samefile`
and `shutil` same-file checks, Node's `fs.realpath` cache and module
de-duplication, and the dpkg check at `rootfs_helpers.rs:218`.

1. **The guest inode is minted from the lower identity once.** The guest
   `st_ino` of an image entry is its cache host inode. That value is stable
   across runs because the cache entry is immutable and published once.
2. **The copy-up table records an origin.** `Published { upper, guest_ino }`
   maps the upper host (dev, ino) to the lower's guest inode. `stat` and
   `fstat` of an upper file look up `upper -> guest_ino` in the per-run
   `DentryCache` inode table, which is already keyed by host (dev, ino).
3. **The origin persists only where the upper outlives the process.** A
   detached or managed container re-attaches its stable scratch
   (`attach_or_create`, `prepare.rs:1587-1597`). There, copy-up also writes
   `user.carrick.origin` (the lower `stack_key` and host inode) on the upper
   file before the publishing rename, and attach rebuilds the map lazily on
   first stat. This mirrors overlayfs's `origin` xattr, written from its man
   page and documentation, without reading its source.
4. **Collisions.** An inode created in the upper could reuse a number that is
   also a lower inode, because the upper and the cache share a volume. Fresh
   upper files therefore get guest inodes from the same map with a high-bit
   tag (`1 << 63` OR'd with the upper host inode). The tag is checked as a
   typed `GuestIno` domain, not as a bare `u64`.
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
3. A publishes: the rename into place, the origin record, re-targeting of the
   open descriptions, and a wake of the waiters on `L`.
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
| macOS (APFS) | cache dir on the scratch volume | `clonefile` (O(1)) | sidecar whiteouts and `user.carrick.*` xattrs | Default today. The same gap fixes apply, and macOS needs its own run of the probe (#3577 may already be live there). |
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
   - adds the copy-up table, streaming copy-up, the inode origin map and the
     descriptor re-targeting;
   - brings the contract rows to the blessed oracle on ARM and x86;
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
   - `create_file_from_rootfs`, the whole-file buffer copy-up;
   - finally the `CARRICK_FS_CACHED_LOWER=0` opt-out, after one release train
     with no regression ("no V2 beside V3").

   The attached exec overlay (`exec_overlay`, `prepare.rs:1577`) and managed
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
- It is not yet correct on Linux. The contract probe found these failures in
  that mode (`carrick-x86-cached` in the PR):
  - chmod and chown are silently dropped (mode stays `100644`, owner `0:0`);
  - `truncate` of a lower file returns `EROFS` (30);
  - `utimensat` ignores the requested times, and the file reports roughly the
    current time;
  - `setxattr` returns `ENOENT` (2);
  - a file recreated over a whiteout is invisible to `stat` and `readdir`;
  - `st_ino` changes on copy-up, rename and link, and a directory's `st_ino`
    changes once it is merged (`dir_ino_stable=false`);
  - **a lower-directory rename returns 0 and loses the children under both
    names** (data loss, #3577);
  - a read-only descriptor opened before copy-up keeps the old bytes.

  It shares the copy path's `dir_nlink`, rename and `O_TMPFILE` (#3575)
  differences. Those rows are phase 2's work list. Separately, the faster
  startup exposed the x86 teardown death tracked in #3249: it hit 3 of 8
  sequential runs, plus layered pair 2 above.

**What is not probed.** The macOS HVF default (the same layered root) and the
ARM signed case have not run: this worker has no Mac. The contract's
signed-embed binding is red today only because of its `status == "blessed"`
assertion. Row-level divergence is witnessed by the x86 `carrick run` of the
same probe source (with the `x86_64` musl build), not by that binding.

## Carrick today (the per-run copy), against the Docker diagnostic

The same probe source ran through production `carrick run` on x86 KVM. It
matches all rows except these:

| Row | Docker overlay2 | Carrick today | Why |
|---|---|---|---|
| `whiteout_recreate_new_ino` | true | false | The per-run file is really deleted, and ext4 reuses its inode |
| `dir_nlink_after_mkdir` | 1 | 3 | A real directory |
| `rename_lower_dir_errno`, `rename_lower_dir_child_stat_errno`, `rename_lower_dir_source_child_stat_errno` | 18, 2, 0 (`EXDEV`, source intact) | 0, 0, 2 (moved) | A real directory |
| `tmpfile_*_errno` | 0 | 20 (`ENOTDIR`) | A pre-existing O_TMPFILE gap, follow-up |
| `mmap_{shared,private}_after_copyup` | lower bytes | new bytes | The write lands in the same host inode |

The per-run copy already matches Docker for copy-up on write and metadata,
whiteouts, opaque directories, the readdir merge, file renames, hard links,
inode and device stability, and `statfs`. Phase 2 must keep all of those.

## Director rulings and phase 2 sequencing (2026-12-03)

The director accepted this design on 2026-12-03 as the phase 2 plan with three
rulings:

1. **Lower-directory rename gives `EXDEV`, matching Docker overlay2.** Callers
   fall back to copy and delete. No recursive copy-up. Implemented on every
   host in #3577 (landed 2026-12-04).
2. **`nlink` of a merged directory is `1`, matching overlayfs.** It is a
   contract row.
3. **`statfs` reports the scratch volume's real free blocks and inodes**
   (phase 2).

**Sequencing and phase 2 acceptance** (#3573, #3574):

- Phase 2 starts after #3577 (landed 2026-12-04, fixing the error-path leak and
  `EXDEV` in `rename_with_flags_and_publish`) and builds on top of it.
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
