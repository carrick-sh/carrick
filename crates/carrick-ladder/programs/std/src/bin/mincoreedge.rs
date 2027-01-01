//! mincore edge errno probe. Linux distinguishes an invalid residency-vector
//! pointer (EFAULT) from an address range that is not fully mapped (ENOMEM).
//! Carrick's handler used to check only the first and last page of the input
//! range and then blindly report success, which let mapped-hole ranges pass.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

fn main() {
    let page = page();
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let there = map(
        -1,
        0,
        3 * page,
        both,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
    );
    let mut seen = [0_u8; 3];
    let mut asks = |from: usize, len: usize| {
        refused(unsafe { libc::mincore(there.add(from).cast(), len, seen.as_mut_ptr().cast()) })
    };
    println!("mapped={}", asks(0, 3 * page));
    println!("unaligned_einval={}", asks(1, page) == libc::EINVAL);
    // With a page in the middle that is gone.
    unmap(unsafe { there.add(page) }, page);
    println!("hole_enomem={}", asks(0, 3 * page) == libc::ENOMEM);
    let nowhere = unsafe { libc::mincore(there.cast(), page, core::ptr::null_mut()) };
    println!(
        "nowhere_to_write_efault={}",
        refused(nowhere) == libc::EFAULT
    );
    unmap(there, page);
    unmap(unsafe { there.add(2 * page) }, page);
}
