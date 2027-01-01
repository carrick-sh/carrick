//! Linux memory-management flag and error matrix conformance probe.
//!
//! Compact table-driven matrix covering flag combinations, boundary/alignment
//! errors, and state-transition invariants for:
//!  - mmap(2)
//!  - mprotect(2)
//!  - madvise(2)
//!  - mincore(2)
//!  - mremap(2)
//!
//! Output format: deterministic `key=value` lines diffed line-by-line against
//! the native Linux oracle.

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::*;

const BOTH: i32 = libc::PROT_READ | libc::PROT_WRITE;
const OURS: i32 = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS;
/// No prot and no flag of any call.
const NOTHING: i32 = 1 << 28;

fn name(error: i32) -> String {
    match error {
        0 => "fine".into(),
        libc::EINVAL => "EINVAL".into(),
        libc::ENOMEM => "ENOMEM".into(),
        libc::EEXIST => "EEXIST".into(),
        libc::EFAULT => "EFAULT".into(),
        other => format!("errno {other}"),
    }
}
fn said(call: &str, all: &[(&str, i32)]) {
    for (what, error) in all {
        println!("{call}_{what}={}", name(*error));
    }
}
fn fresh(pages: usize) -> *mut u8 {
    map(-1, 0, pages * page(), BOTH, OURS)
}
/// A page that nobody has. Nothing may be printed as long as somebody counts on it.
fn nobodys() -> *mut u8 {
    let there = fresh(1);
    unmap(there, page());
    there
}
fn get(at: *mut u8) -> u8 {
    unsafe { at.read_volatile() }
}
fn put(at: *mut u8, byte: u8) {
    unsafe { at.write_volatile(byte) }
}
fn advises(at: *mut u8, len: usize, what: i32) -> i32 {
    refused(unsafe { libc::madvise(at.cast(), len, what) })
}
fn protects(at: *mut u8, len: usize, prot: i32) -> i32 {
    // Asked directly: the C library would make an odd place even.
    refused(unsafe { libc::syscall(libc::SYS_mprotect, at, len, prot) })
}
/// Which of these pages are in memory, or the error.
fn in_memory<const N: usize>(at: *mut u8) -> Result<[bool; N], i32> {
    let mut seen = [0_u8; N];
    match refused(unsafe { libc::mincore(at.cast(), N * page(), seen.as_mut_ptr().cast()) }) {
        0 => Ok(seen.map(|one| one & 1 == 1)),
        error => Err(error),
    }
}
fn maps() {
    let page = page();
    let asks = |at: *mut u8, len: usize, prot: i32, flags: i32, from: i64| {
        let now = unsafe { libc::mmap(at.cast(), len, prot, flags, -1, from) };
        if now == libc::MAP_FAILED {
            return errno();
        }
        unmap(now.cast(), len);
        0
    };
    let none = core::ptr::null_mut();
    let (anon, private) = (libc::MAP_ANONYMOUS, libc::MAP_PRIVATE);
    let (fixed, careful) = (OURS | libc::MAP_FIXED, OURS | libc::MAP_FIXED_NOREPLACE);
    let taken = fresh(1);
    let all = [
        ("no_kind", asks(none, page, BOTH, anon, 0)),
        (
            "both_kinds",
            asks(none, page, BOTH, libc::MAP_SHARED | private | anon, 0),
        ),
        ("no_length", asks(none, 0, BOTH, OURS, 0)),
        ("offset_of_1", asks(none, page, BOTH, OURS, 1)),
        ("unknown_prot", asks(none, page, NOTHING, OURS, 0)),
        (
            "fixed_at_an_odd_place",
            asks((page + 1) as *mut u8, page, BOTH, fixed, 0),
        ),
        (
            "noreplace_over_another",
            asks(taken, page, BOTH, careful, 0),
        ),
        (
            "noreplace_where_nobody_is",
            asks(nobodys(), page, BOTH, careful, 0),
        ),
    ];
    said("mmap", &all);
    unmap(taken, page);
    let (eager, lazy) = (map(-1, 0, page, BOTH, OURS | libc::MAP_POPULATE), fresh(1));
    println!("mmap_populate={:?}", in_memory::<1>(eager));
    println!("mmap_without={:?}", in_memory::<1>(lazy));
    unmap(eager, page);
    unmap(lazy, page);
}
fn protections() {
    let page = page();
    let there = fresh(3);
    let second = unsafe { there.add(page) };
    let all = [
        (
            "odd_place",
            protects(unsafe { there.add(1) }, page, libc::PROT_READ),
        ),
        ("no_length", protects(there, 0, libc::PROT_READ)),
        ("unknown_prot", protects(there, page, NOTHING)),
        ("nobodys", protects(nobodys(), page, libc::PROT_READ)),
    ];
    said("mprotect", &all);
    // The middle of three changes, and the other two don't.
    for nth in 0..3 {
        put(unsafe { there.add(nth * page) }, 0x11 * (nth as u8 + 1));
    }
    let bytes = || [0, 1, 2].map(|nth| get(unsafe { there.add(nth * page) }));
    for (who, prot) in [
        ("none", libc::PROT_NONE),
        ("read", libc::PROT_READ),
        ("both", BOTH),
    ] {
        assert_eq!(protects(second, page, prot), 0);
        let reads = in_a_child(|| (get(second) != 0x22).into());
        let writes = in_a_child(|| {
            put(second, 1);
            (get(second) != 1).into()
        });
        let beside = in_a_child(|| {
            put(there, 1);
            put(unsafe { there.add(2 * page) }, 1);
            0
        });
        let ends = [reads, writes, beside].map(how);
        println!("mprotect_{who}={ends:?}");
    }
    println!("mprotect_keeps={:x?}", bytes());
    unmap(there, 3 * page);
}
fn advice() {
    let page = page();
    let there = fresh(4);
    let nth = |nth: usize| unsafe { there.add(nth * page) };
    let all = [
        (
            "odd_place",
            advises(unsafe { there.add(1) }, page, libc::MADV_NORMAL),
        ),
        ("no_length", advises(there, 0, libc::MADV_NORMAL)),
        ("unknown", advises(there, page, 9999)),
        ("nobodys", advises(nobodys(), page, libc::MADV_DONTNEED)),
        ("normal", advises(there, page, libc::MADV_NORMAL)),
        ("random", advises(there, page, libc::MADV_RANDOM)),
        ("sequential", advises(there, page, libc::MADV_SEQUENTIAL)),
        ("willneed", advises(there, page, libc::MADV_WILLNEED)),
        ("dontdump", advises(there, page, libc::MADV_DONTDUMP)),
        ("dodump", advises(there, page, libc::MADV_DODUMP)),
    ];
    said("madvise", &all);
    for page in 0..4 {
        put(nth(page), 0x21 + page as u8);
    }
    println!(
        "madvise_dontneed={}",
        name(advises(nth(0), page, libc::MADV_DONTNEED))
    );
    println!(
        "madvise_dontneed_leaves={:x?}",
        [0, 1].map(|at| get(nth(at)))
    );
    put(nth(0), 0x21);
    // A child gets the first page as it is, not the second, the third without its bytes, and the last one.
    let (away, wiped) = (libc::MADV_DONTFORK, libc::MADV_WIPEONFORK);
    for round in ["first", "second"] {
        assert_eq!(advises(nth(1), page, away), 0);
        assert_eq!(advises(nth(2), page, wiped), 0);
        for at in 0..4 {
            let end = in_a_child(|| get(nth(at)).into());
            println!("madvise_{round}_child_page_{at}={}", how(end));
        }
        // A child's own child sees the same, although the page that it mapped there is new.
        let end = in_a_child(|| {
            let fixed = OURS | libc::MAP_FIXED_NOREPLACE;
            let now = unsafe { libc::mmap(nth(1).cast(), page, BOTH, fixed, -1, 0) };
            assert_eq!(now, nth(1).cast(), "mmap: errno {}", errno());
            put(nth(1), 0x31);
            put(nth(2), 0x32);
            let inner = in_a_child(|| {
                let sees = [0, 1, 2, 3].map(|at| get(nth(at)));
                i32::from(sees != [0x21, 0x31, 0, 0x24])
            });
            i32::from(how(inner) != "exit:0" || get(nth(2)) != 0x32)
        });
        println!("madvise_{round}_child_and_its_child={}", how(end));
        println!(
            "madvise_{round}_parent={:x?}",
            [0, 1, 2, 3].map(|at| get(nth(at)))
        );
        // All of it taken back.
        assert_eq!(advises(nth(1), page, libc::MADV_DOFORK), 0);
        assert_eq!(advises(nth(2), page, libc::MADV_KEEPONFORK), 0);
        let end = in_a_child(|| {
            let sees = [0, 1, 2, 3].map(|at| get(nth(at)));
            i32::from(sees != [0x21, 0x22, 0x23, 0x24])
        });
        println!("madvise_{round}_taken_back={}", how(end));
    }
    unmap(there, 4 * page);
}
fn what_is_there() {
    let page = page();
    let there = fresh(3);
    let mut byte = 0_u8;
    let mut asks = |at: *mut u8, len: usize, to: *mut u8| {
        let to = if to.is_null() { &raw mut byte } else { to };
        refused(unsafe { libc::mincore(at.cast(), len, to.cast()) })
    };
    let none = core::ptr::null_mut();
    let all = [
        ("odd_place", asks(unsafe { there.add(1) }, page, none)),
        ("no_length", asks(there, 0, none)),
        ("nowhere_to_write", asks(there, page, 1 as *mut u8)),
        ("nobodys", asks(nobodys(), page, none)),
    ];
    said("mincore", &all);
    println!("mincore_new={:?}", in_memory::<3>(there));
    put(there, 1);
    put(unsafe { there.add(2 * page) }, 1);
    println!("mincore_written={:?}", in_memory::<3>(there));
    assert_eq!(advises(there, page, libc::MADV_DONTNEED), 0);
    println!("mincore_after_dontneed={:?}", in_memory::<3>(there));
    unmap(there, 3 * page);
}
fn moves() {
    let page = page();
    let (may, fixed) = (libc::MREMAP_MAYMOVE, libc::MREMAP_FIXED);
    let asks = |at: *mut u8, from: usize, to: usize, how: i32, new: *mut u8| {
        refused(unsafe { libc::mremap(at.cast(), from, to, how, new) } as i64)
    };
    let (there, other) = (fresh(2), fresh(1));
    let odd = |at: *mut u8| unsafe { at.add(1) };
    let all = [
        ("odd_place", asks(odd(there), page, 2 * page, may, other)),
        ("to_no_length", asks(there, page, 0, 0, other)),
        ("from_no_length", asks(there, 0, 2 * page, 0, other)),
        ("unknown_flag", asks(there, page, 2 * page, 1 << 30, other)),
        (
            "fixed_without_maymove",
            asks(there, page, page, fixed, other),
        ),
        (
            "fixed_to_an_odd_place",
            asks(there, page, page, may | fixed, odd(other)),
        ),
        ("nobodys", asks(nobodys(), page, 2 * page, may, other)),
    ];
    said("mremap", &all);
    // Over another one. The old place is nobody's then.
    put(there, 0x44);
    put(other, 0x88);
    let error = asks(there, page, page, may | fixed, other);
    let left = in_memory::<1>(there);
    println!("mremap_over_another={}", name(error));
    println!("mremap_has={:#x} left={left:?}", get(other));
    // Or it stays, with new pages.
    let second = unsafe { there.add(page) };
    put(second, 0x33);
    let now = unsafe { libc::mremap(second.cast(), page, page, may | libc::MREMAP_DONTUNMAP) };
    assert_ne!(now, libc::MAP_FAILED, "mremap: errno {}", errno());
    println!("mremap_dontunmap={:x?}", [get(now.cast()), get(second)]);
    println!("mremap_dontunmap_moves={}", now != second.cast());
    unmap(now.cast(), page);
    unmap(second, page);
    unmap(other, page);
}
fn main() {
    maps();
    protections();
    advice();
    what_is_there();
    moves();
}
