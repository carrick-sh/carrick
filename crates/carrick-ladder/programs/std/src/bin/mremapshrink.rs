//! `mremap(2)` shrink unmaps the freed tail `[old+new_size, old+old_size)`.
//!
//! Maps a private anonymous region, shrinks it to one page, and checks that the
//! kept head page remains readable while a forked child reading the first page
//! past the new end dies with `SIGSEGV`.

use conformance_probes::{Child, must};

const PAGE: usize = 4096;
const BIG: usize = 512 * PAGE; // 2 MiB
const KEEP: usize = PAGE; // shrink to one page

fn main() {
    // Map a private anonymous region and touch every page so it's fully backed.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            BIG,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    let mapped = p != libc::MAP_FAILED;
    println!("mmap_ok={mapped}");
    if !mapped {
        println!("shrink_ok=false\nkept_readable=false\ntail_unmapped=false");
        return;
    }
    let base = p as *mut u8;
    unsafe {
        for i in (0..BIG).step_by(PAGE) {
            *base.add(i) = 0xAB;
        }
    }

    // Shrink to one page. MREMAP_MAYMOVE; Linux returns the same addr here.
    let np = unsafe { libc::mremap(p, BIG, KEEP, libc::MREMAP_MAYMOVE) };
    let shrink_ok = np != libc::MAP_FAILED;
    println!("shrink_ok={shrink_ok}");
    let head = if shrink_ok { np as *mut u8 } else { base };

    // The kept head page is still readable.
    let kept = unsafe { std::ptr::read_volatile(head) } == 0xAB;
    println!("kept_readable={kept}");

    // A forked child touches the first page behind the new end. On Linux that
    // page is unmapped and the child dies by SIGSEGV.
    let tail = unsafe { head.add(KEEP) };
    let pid = unsafe { must(libc::fork()) };
    if pid == 0 {
        let v = unsafe { std::ptr::read_volatile(tail) };
        std::hint::black_box(v);
        unsafe { libc::_exit(0) }; // reached only if the tail is still mapped
    }
    let status = unsafe { Child::of(pid).ended() };
    let tail_unmapped = libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSEGV;
    println!("tail_unmapped={tail_unmapped}");
}
