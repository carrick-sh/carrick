//! A `MAP_SHARED` file mmap requesting `PROT_READ | PROT_EXEC` (no `PROT_WRITE`)
//! must SUCCEED, exactly as it does on Linux — e.g. the dynamic loader maps
//! executable file segments this way, and CPython's `test_mmap`
//! `test_access_parameter` opens `mmap.mmap(fd, n, prot=PROT_READ|PROT_EXEC)`.
//!
//! carrick backs such a mapping with a host `mmap(MAP_SHARED, fd)` alias. macOS
//! REJECTS `MAP_SHARED | PROT_EXEC` of an ordinary file with EPERM (hardened
//! runtime: only code-signed/validated pages may be shared-executable). carrick
//! used to forward the guest's `PROT_EXEC` straight to that host mmap, so the
//! host mmap failed and the whole alias build errored — which wedged the guest
//! (the syscall never returned: an apparent hang).
//!
//! The host backing does NOT need to be executable: the guest executes through
//! HVF's stage-2 (mapped RWX) and its own stage-1 page tables (UXN clear), never
//! through the host pointer, which carrick only ever reads. So carrick must drop
//! `PROT_EXEC` from the host mmap. INVARIANT: the mmap returns a valid pointer
//! and the file content is readable through it.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const BYTES: &[u8] = b"abcdefghij";

fn asks(who: &str, file: i32) {
    write(file, BYTES);
    let runs = libc::PROT_READ | libc::PROT_EXEC;
    let len = BYTES.len();
    let there = unsafe { libc::mmap(core::ptr::null_mut(), len, runs, libc::MAP_SHARED, file, 0) };
    if there == libc::MAP_FAILED {
        println!("{who}_error={}", errno());
    } else {
        let same = unsafe { core::slice::from_raw_parts(there.cast::<u8>(), len) } == BYTES;
        println!("{who}_has_the_bytes={same}");
        unmap(there.cast(), len);
    }
    close(file);
}
fn main() {
    // A file with a name, and one that never had one.
    let path = at("mmapexecshared.bin");
    asks("named", new(&path));
    remove(&path);
    let name = c"mmapexecshared".as_ptr();
    let file = must(unsafe { libc::syscall(libc::SYS_memfd_create, name, libc::MFD_CLOEXEC) });
    asks("memfd", file as i32);
}
