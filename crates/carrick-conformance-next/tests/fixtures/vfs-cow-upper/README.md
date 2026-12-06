# Copy-on-write rootfs semantics (#3573)

Clean-room fixture for `kernel.vfs.cow-upper`. Every operation mutates an
entry that ships in `python:3.12-slim` (Debian 13), so it lands on the image
layer: Docker's overlay2 lower, and Carrick's immutable cache lower (or,
today on Linux, the per-run copy). The probe prints one `row=value` line per
observation, using errno numbers and booleans only. Inode numbers, device
numbers and image timestamps are not portable, so stability is reported as
equality between two observations. No waits, subprocesses or threads.

Rows: copy-up on append-write, chmod, chown, truncate, utimensat and
setxattr; whiteout on unlink and recreate; readdir merge after create,
unlink and mkdir; directory link count; opaque directory after rmdir and
mkdir; ENOTEMPTY on a non-empty lower directory; rename of a lower file
(same directory and across directories), of a lower directory and of an
upper directory, and over a lower file; hard link to a lower file; O_TMPFILE
in a lower and an upper directory; MAP_SHARED and MAP_PRIVATE views of a
lower file after another descriptor copies it up; statfs type and free
space; and st_dev agreement across layers.

The signed runner rebuilds the probe with its source fingerprint:

```sh
CARRICK_RUN_ID=3573-vfs-cow env -u RUSTC_WRAPPER CARRICK_SCCACHE=0 just test-conformance-next case_vfs_cow_upper_semantics --nocapture
```

After stopping Carrick (on a hosted `ubuntu-24.04-arm` runner, not `carrick-m4`
— phase 2 task), run the same static ELF in native ARM64 Docker and bless
`oracle.json` (`status = "blessed"`, `platform = "linux/arm64"`):

```sh
docker run --rm --platform linux/arm64 --mount "type=bind,src=$PWD/target/vfs-cow-upper/aarch64-unknown-linux-musl/release/vfs-cow-upper,dst=/opt/vfs-cow-upper,readonly" python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 timeout 10 /opt/vfs-cow-upper
```

The committed stdout is verified against native x86_64 Docker (`overlay2`,
kernel 6.12.115, `/sys/module/overlay/parameters/{redirect_dir,index,xino_auto,metacopy}`
all `N`) and stays `status = "pending"` until the hosted `ubuntu-24.04-arm`
bless completes in phase 2. On Linux x86_64 with `/dev/kvm`, the committed KVM
binding builds the `x86_64-unknown-linux-musl` ELF of the same source and runs
it against the layered `RootFsVfs` (`RootFs::from_immutable_host_dir` +
`HostFsBackend`) on the production CPL0 pool:

```sh
bash -c 'exec 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&-; CARRICK_RUN_ID=3573-vfs-cow-x86 RUST_TEST_THREADS=1 cargo test --locked -p carrick-vmm-kvm --test cpl0_initial_mm serial_host_root_vfs_cow_upper_semantics -- --exact --ignored --nocapture'
```

Some rows depend on the oracle kernel's overlay configuration:

| Row | Depends on |
|---|---|
| `rename_lower_dir_errno` | `redirect_dir` (off gives `EXDEV`) |
| `*_ino_stable` | all layers on one filesystem, or `xino` |
| `copyup_write_prefd_content` | Linux 4.19 or later |
| `tmpfile_*` | Linux 6.6 or later |

The bless records the kernel and the overlay module parameters
(`redirect_dir`, `index`, `xino_auto`, `metacopy`). Where a runner's kernel or
overlay options disagree with a 2026-12-03 director ruling (`EXDEV` on
lower-directory rename, merged-directory `nlink = 1`, scratch-volume `statfs`),
the director ruling takes precedence.

`whiteout_recreate_new_ino` pins overlay behaviour, where the lower inode
stays alive. It is not a general Linux guarantee: plain Linux may reuse a
freed inode number.
