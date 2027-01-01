//! mmap(/dev/zero) probe. A private mapping of /dev/zero is the classic
//! anonymous-zero-page idiom (predating MAP_ANONYMOUS): the mapping must
//! succeed and every byte must read back as zero. carrick routes character
//! devices specially, so a /dev/zero mmap that didn't fall back to a
//! zero-filled anonymous page would either fail or hand back garbage. This
//! probe pins both the success and the zero-fill. The harness diffs carrick vs
//! Linux line by line.
//!
//! Deterministic: two booleans only (mmap succeeded; first bytes are zero).
//! Never the mapping address.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let (file, page) = (open(&c"/dev/zero".to_owned(), libc::O_RDWR), page());
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let [one, other] = [(); 2].map(|()| map(file, 0, page, both, libc::MAP_PRIVATE));
    close(file);
    let all =
        |at: *mut u8, byte: u8| (0..page).all(|i| unsafe { at.add(i).read_volatile() } == byte);
    println!("zeros={}", all(one, 0) && all(other, 0));
    // Each has pages of its own.
    unsafe { one.write_bytes(0x5a, page) };
    println!("written={}", all(one, 0x5a));
    println!("other_still_zeros={}", all(other, 0));
    unmap(one, page);
    unmap(other, page);
}
