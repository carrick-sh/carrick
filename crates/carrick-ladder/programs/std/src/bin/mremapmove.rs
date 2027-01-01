//! mremap MOVE/SHRINK reclamation probe. glibc's `mremap_chunk` grows a large
//! mmapped malloc chunk by `mremap(p, old, new, MREMAP_MAYMOVE)`; on Linux a
//! moving mremap UNMAPS the source and a shrinking mremap UNMAPS the freed tail,
//! returning those VAs to the kernel. carrick previously left both MAPPED with
//! their stale bytes and never reclaimed the VA, so its view of which pages are
//! mapped diverged from glibc's — corrupting the mmapped-chunk bookkeeping
//! across a realloc-grow cascade (CPython multiprocessing test_connection's
//! 16 MiB pipe round-trip aborted with `mremap_chunk: aligned_OK` /
//! `unaligned fastbin`). This probe drives the same pattern directly and checks
//! the data survives every move, plus that a shrink's freed tail is no longer
//! resident (mincore → ENOMEM on real Linux). Booleans only → deterministic.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const BOTH: i32 = libc::PROT_READ | libc::PROT_WRITE;
const OURS: i32 = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;

fn all(at: *mut u8, len: usize, byte: u8) -> bool {
    unsafe { core::slice::from_raw_parts(at, len) }
        .iter()
        .all(|has| *has == byte)
}
/// Whether this page belongs to somebody.
fn is_mapped(at: *mut u8) -> bool {
    let mut seen = 0_u8;
    let answer = unsafe { libc::mincore(at.cast(), page(), (&raw mut seen).cast()) };
    match refused(answer) {
        0 => true,
        libc::ENOMEM => false,
        other => panic!("mincore: errno {other}"),
    }
}
fn resized(at: *mut u8, from: usize, to: usize, how: i32) -> *mut u8 {
    let now = unsafe { libc::mremap(at.cast(), from, to, how) };
    assert_ne!(now, libc::MAP_FAILED, "mremap: errno {}", errno());
    now.cast()
}
fn main() {
    let page = page();
    // It has a neighbour, so it can't become longer where it is.
    let place = map(-1, 0, 5 * page, BOTH, OURS);
    unsafe { place.write_bytes(b'X', 4 * page) };
    let error = refused(unsafe { libc::mremap(place.cast(), 4 * page, 6 * page, 0) } as i64);
    println!("no_room_enomem={}", error == libc::ENOMEM);
    let mut len = 6 * page;
    let mut at = resized(place, 4 * page, len, libc::MREMAP_MAYMOVE);
    // Nothing is printed before: that may take memory, and it could come to the old place.
    let old = in_a_child(|| unsafe { place.read_volatile() }.into());
    println!("moved={}", at != place);
    println!("old_place_is_gone={}", how(old));
    println!("bytes_came_along={}", all(at, 4 * page, b'X'));
    println!(
        "the_new_ones_are_zeros={}",
        all(unsafe { at.add(4 * page) }, 2 * page, 0)
    );
    unmap(unsafe { place.add(4 * page) }, page);

    // Longer and longer, as an allocator does it.
    unsafe { at.write_bytes(b'X', len) };
    for _ in 0..64 {
        let longer = len + 5 * page;
        at = resized(at, len, longer, libc::MREMAP_MAYMOVE);
        unsafe { at.add(len).write_bytes(b'X', longer - len) };
        len = longer;
    }
    println!("move_integrity={}", all(at, len, b'X'));
    // And down to one page. What was behind it is nobody's.
    let one = resized(at, len, page, 0);
    let (head, tail) = (is_mapped(one), is_mapped(unsafe { one.add(4 * page) }));
    println!("stays={}", one == at);
    println!("head_is_mapped={head}");
    println!("shrink_unmaps_tail={}", !tail);
    println!("byte={:#x}", unsafe { one.read_volatile() });
    let fresh = map(-1, 0, 1 << 20, BOTH, OURS);
    println!("fresh_is_zeroed={}", all(fresh, 1 << 20, 0));
    unmap(fresh, 1 << 20);
    unmap(one, page);
}
