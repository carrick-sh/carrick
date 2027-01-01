//! `unlinkat(AT_FDCWD, "/dev/shm/<f>", 0)` must remove a file created via the
//! same bind-mounted path. carrick mounts `/dev/shm` as a host-backed BindVfs;
//! the unlink/unlinkat dispatcher must route through `vfs_mounts.resolve` (not
//! straight to `rootfs_vfs`) or a file created through the bind mount could
//! never be removed through the same guest path. LTP's `tst_test setup_ipc` creates `/dev/shm/ltp_<…>` with
//! `O_CREAT|O_EXCL` and `SAFE_UNLINK`s the name immediately (the mapping
//! survives); a busted unlink path TBROKs the entire `tst_checkpoint`-using
//! signals suite.
//!
//! Invariants encoded:
//!   1. `mkdir(/dev/shm)` already exists (carrick BindVfs / Linux tmpfs).
//!   2. `open(/dev/shm/probe_unlink, O_CREAT|O_EXCL|O_RDWR, 0600)` succeeds.
//!   3. `access(F_OK)` on the new path returns 0.
//!   4. `unlinkat(AT_FDCWD, path, 0)` returns 0.
//!   5. `access(F_OK)` afterwards returns -1 with errno=ENOENT.
//!   6. As a stronger guard, repeat the same sequence with `unlink` (the
//!      libc wrapper, which on glibc-aarch64 calls SYS_unlinkat with flag=0).
//!      Both spellings must route through the BindVfs.
//!
//! Deterministic output: one bool per invariant, plus the post-unlink errno.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CString;

fn main() {
    let [folder, file, inner] = ["", "unlinkat_probe", "unlinkat_dir"].map(at);
    // The place itself is there.
    let error = refused(unsafe { libc::mkdir(folder.as_ptr(), 0o777) });
    println!("mkdir_eexist={}", error == libc::EEXIST);
    let there = |path: &CString| refused(unsafe { libc::access(path.as_ptr(), libc::F_OK) });
    let unlinkat = |path: &CString, how: i32| {
        refused(unsafe { libc::unlinkat(libc::AT_FDCWD, path.as_ptr(), how) })
    };
    for who in ["unlinkat", "unlink"] {
        close(new(&file));
        println!("{who}_before={}", there(&file));
        match who {
            "unlink" => remove(&file),
            _ => println!("{who}={}", unlinkat(&file, 0)),
        }
        println!("{who}_after_enoent={}", there(&file) == libc::ENOENT);
    }
    println!("once_more_enoent={}", unlinkat(&file, 0) == libc::ENOENT);
    // A file isn't a folder, and the other way.
    close(new(&file));
    must(unsafe { libc::mkdir(inner.as_ptr(), 0o755) });
    println!(
        "file_as_folder_enotdir={}",
        unlinkat(&file, libc::AT_REMOVEDIR) == libc::ENOTDIR
    );
    println!(
        "folder_as_file_eisdir={}",
        unlinkat(&inner, 0) == libc::EISDIR
    );
    println!("bad_flag_einval={}", unlinkat(&file, 1) == libc::EINVAL);
    println!("folder={}", unlinkat(&inner, libc::AT_REMOVEDIR));
    remove(&file);
}
