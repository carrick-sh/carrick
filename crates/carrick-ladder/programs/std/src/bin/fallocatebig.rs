//! fallocate(2) range-overflow probe. Linux validates offset+len before
//! touching the file: if the requested range would exceed the maximum file
//! size (offset+len overflows the signed 64-bit byte count), fallocate fails
//! with EFBIG and the file is untouched. carrick previously computed the end
//! offset without the overflow check and either succeeded or faulted on the
//! wrap. This probe pins the EFBIG contract and a normal allocation as the
//! control. The harness diffs carrick vs Linux line by line.
//!
//! Deterministic: two booleans only (never sizes/addresses/times).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let path = at("falloc");
    let file = new(&path);
    let len = || unsafe { must(libc::lseek(file, 0, libc::SEEK_END)) };
    unsafe {
        // The end would be behind the last byte that a file can have.
        let error = refused(libc::fallocate(file, 0, i64::MAX - 4096, 8192));
        println!("overflow_efbig={}", error == libc::EFBIG);
        println!("overflow_leaves={}", len());
        println!("normal_ok={}", libc::fallocate(file, 0, 0, 4096) == 0);
    }
    println!("normal_has={}", len());
    close(file);
    remove(&path);
}
