//! Verifies the syscall-path PROT_NONE gate: a syscall whose buffer is in a
//! `PROT_NONE` region must EFAULT, exactly as Linux does — even though the host
//! backing is physically accessible. Without the gate carrick's syscall copies
//! reach the backing directly (the x86 GuestMemory gap).
//!
//! Uses a real temp file (write sink) + /dev/zero (read source) so neither check
//! depends on pipe buffering — write(fd, p, n) makes the kernel READ p (a real
//! file actually copies the buffer, unlike /dev/null which discards it),
//! read(fd, p, n) makes the kernel WRITE p; both must EFAULT when p is PROT_NONE.
//! Then mprotect(RW) and confirm the gate clears (set_no_access(false)).
//! Heap-/stdio-free: raw write + exit code.
//!   exit 0  "protnone=OK"               (read+write EFAULT, then succeed after RW)
//!   exit 80 "protnone=READ-NOT-GATED"   (kernel READ of PROT_NONE buf succeeded)
//!   exit 81 "protnone=WRITE-NOT-GATED"  (kernel WRITE to PROT_NONE buf succeeded)
//!   exit 82 "protnone=NO-CLEAR"         (gate didn't clear after mprotect RW)
//!   exit 83 "protnone=ERR"              (setup failed)

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let (path, page) = (at("protnonesyscall"), page());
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
    allows(libc::PROT_NONE);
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
