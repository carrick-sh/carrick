//! Legacy x86_64-only fs syscalls. glibc AND musl issue the LEGACY x86_64 numbers
//! for these wrappers (unlink=87, rmdir=84, link=86, symlink=88, chmod=90,
//! chown=92, rename=82, creat=85, mknod=133), NOT their asm-generic `*at`
//! successors. carrick's unified dispatcher is keyed on the asm-generic/aarch64
//! canonical numbers, so `carrick_hal::x8664_arch::normalize_syscall` must
//! arg-shim each legacy call to its `*at` canonical (e.g. unlink(path) ->
//! unlinkat(AT_FDCWD, path, 0)) or it falls through to -ENOSYS.
//!
//! Oracle-gated: every line is `true` on real Linux (glibc + musl). Any `false`
//! is a missing shim. mkdir(83)/access are already shimmed (regression guards).

#[path = "../slice6/names.rs"]
mod names;
#[path = "../slice6/mod.rs"]
mod slice6;

use names::*;
use slice6::*;

fn main() {
    let [base, f, f2, sym, fifo] =
        ["", "/f", "/f2", "/l", "/fifo"].map(|name| at(&format!("legacyfs{name}")));
    unsafe { libc::umask(0o022) };
    let links = |path| stat(path).expect("stat").st_nlink;
    unsafe {
        must(libc::mkdir(base.as_ptr(), 0o755));
        let file = must(libc::creat(f.as_ptr(), 0o666));
        write(file, b"hi");
        println!(
            "creat mode={:o} flags={:o}",
            stat(&f).expect("stat").st_mode,
            libc::fcntl(file, libc::F_GETFL) & libc::O_ACCMODE
        );
        close(file);
        must(libc::chmod(f.as_ptr(), 0o600));
        println!("chmod mode={:o}", stat(&f).expect("stat").st_mode);
        must(libc::chown(f.as_ptr(), 5, 6));
        let it = stat(&f).expect("stat");
        println!("chown={}:{}", it.st_uid, it.st_gid);
        must(libc::link(f.as_ptr(), f2.as_ptr()));
        println!("link={}", links(&f));
        must(libc::unlink(f2.as_ptr()));
        println!("unlink={}", links(&f));
        must(libc::symlink(c"f".as_ptr(), sym.as_ptr()));
        let mut to = [0u8; 16];
        let len = must(libc::readlink(
            sym.as_ptr(),
            to.as_mut_ptr().cast(),
            to.len(),
        ));
        println!("readlink={}", String::from_utf8_lossy(&to[..len as usize]));
        must(libc::rename(f.as_ptr(), f2.as_ptr()));
        let there = |path: &std::ffi::CString| refused(libc::access(path.as_ptr(), libc::F_OK));
        println!("rename={} {}", there(&f), there(&f2));
        must(libc::mknod(fifo.as_ptr(), libc::S_IFIFO | 0o644, 0));
        println!("mknod mode={:o}", stat(&fifo).expect("stat").st_mode);
    }
    // creat(2) cuts what is there.
    close(must(unsafe { libc::creat(f2.as_ptr(), 0o777) }));
    let it = stat(&f2).expect("stat");
    println!("creat_again size={} mode={:o}", it.st_size, it.st_mode);
    for path in [&f2, &sym, &fifo] {
        remove(path);
    }
    remove_folder(&base);
}
