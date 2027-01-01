//! memfd_create(name, flags): an anonymous in-memory file. carrick modelled it
//! ENOSYS (LTP TCONF'd "not supported"); now it creates an unlinked writable
//! file and validates flags/name like Linux. Stands in for LTP memfd_create02
//! (flag + name validation; NO sealing). Uses the raw syscall so musl's wrapper
//! can't pre-validate. Deterministic booleans, line-exact vs Linux.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;
use std::ffi::CStr;

const SEALS: u32 = libc::MFD_ALLOW_SEALING;

fn makes(name: *const libc::c_char, how: u32) -> i64 {
    unsafe { libc::syscall(libc::SYS_memfd_create, name, how) }
}
fn main() {
    let name: &CStr = c"probe";
    for (what, how) in [
        ("plain", 0),
        ("cloexec", libc::MFD_CLOEXEC),
        ("sealing", SEALS),
    ] {
        let file = must(makes(name.as_ptr(), how)) as i32;
        let mut stat: libc::stat = unsafe { core::mem::zeroed() };
        let flags = unsafe {
            must(libc::fstat(file, &mut stat));
            must(libc::fcntl(file, libc::F_GETFD))
        };
        println!("{what}_closes_at_an_exec={}", flags == libc::FD_CLOEXEC);
        println!("{what}_len={} names={}", stat.st_size, stat.st_nlink);
        println!("{what}_kind={:o}", stat.st_mode & libc::S_IFMT);
        write(file, b"bytes");
        println!("{what}_has_them={}", read_at(file, 9, 0) == b"bytes");
        close(file);
    }
    let error = refused(makes(name.as_ptr(), 0x100));
    println!("bad_flag_einval={}", error == libc::EINVAL);
    let error = refused(makes(core::ptr::null(), 0));
    println!("null_name_efault={}", error == libc::EFAULT);
    // 249 letters are the most.
    let long = [&[b'a'; 250][..], &[0]].concat();
    println!(
        "name_of_250_einval={}",
        refused(makes(long.as_ptr().cast(), 0)) == libc::EINVAL
    );
    close(must(makes(long[1..].as_ptr().cast(), 0)) as i32);
    println!("name_of_249_goes_well=true");
}
