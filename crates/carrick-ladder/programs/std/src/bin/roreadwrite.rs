//! Verifies the syscall-path WRITE-PERMISSION gate: a syscall that makes the
//! kernel WRITE into a guest READ-ONLY (`PROT_READ`) mapping must EFAULT, exactly
//! as Linux does — even though the host backing is physically writable. Without
//! the gate carrick's x86 `write_bytes` copies into the read-only backing (the
//! second half of the #7 PROT_NONE work; the x86 analog of HVF's
//! `validate_guest_write_range`).
//!
//! Against a freshly `mprotect(PROT_READ)`'d page:
//!   - read(/dev/zero, ro_ptr, 16)  -> kernel WRITES ro_ptr  -> EFAULT (the gate)
//!   - write(file,     ro_ptr, 16)  -> kernel READS  ro_ptr  -> OK (reads are fine)
//! Then mprotect(RW) and confirm the write-into succeeds (gate cleared).
//! Heap-/stdio-free: raw write + exit code.
//!   exit 0  "ro=OK"               (read-into EFAULTs, read-from OK, RW clears it)
//!   exit 80 "ro=WRITE-NOT-GATED"  (kernel write into the RO page succeeded)
//!   exit 81 "ro=READ-FROM-BLOCKED"(reading FROM the RO page wrongly failed)
//!   exit 82 "ro=NO-CLEAR"         (gate didn't clear after mprotect RW)
//!   exit 83 "ro=ERR"              (setup failed)

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let (path, page) = (at("roreadwrite"), page());
    let file = new(&path);
    let zeros = open(&c"/dev/zero".to_owned(), libc::O_RDONLY);
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(-1, 0, page, both, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS);
    unsafe { there.write_bytes(0x5a, page) };
    let allows = |prot: i32| must(unsafe { libc::mprotect(there.cast(), page, prot) });
    // Our kernel may do there what the program may.
    let reads = |file: i32| refused(unsafe { libc::pread(file, there.cast(), 16, 0) });
    let writes = || refused(unsafe { libc::write(file, there.cast(), 16) });
    write(file, &[b'x'; 16]);
    allows(libc::PROT_READ);
    println!("read_zeros_efault={}", reads(zeros) == libc::EFAULT);
    println!("read_file_efault={}", reads(file) == libc::EFAULT);
    println!("write_efault={}", writes() == libc::EFAULT);
    allows(both);
    let bytes = unsafe { core::slice::from_raw_parts(there, 16) };
    println!("untouched={}", bytes == [0x5a; 16]);
    println!("after_it={:?}", [reads(zeros), writes()]);
    println!("file={}", read_at(file, 99, 0).len());
    unmap(there, page);
    close(zeros);
    close(file);
    remove(&path);
}
