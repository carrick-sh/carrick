//! mmap/mremap and MAP_SHARED file-mapping COHERENCE probe. Built to surface
//! the suspected apt DynamicMMap cache bug: apt grows a MAP_SHARED file mapping
//! via mremap and relies on shared-mapping write-through to the file. If carrick
//! models MAP_SHARED as a private snapshot, or loses pages on mremap-grow, the
//! coherence/preservation bools below diverge from real arm64 Linux.
//!
//! The conformance harness runs this identical static binary under carrick and
//! real Linux and diffs line by line — a divergent line names the exact edge.
//!
//! Deterministic only: NEVER print addresses or varying sizes. Print booleans,
//! read-back contents, rc, or errno. Each fallible call yields `=ERR:<errno>`
//! on failure. Patterns are built in RUNTIME-page units (sysconf), not a
//! hardcoded 4096, so every assertion holds by construction on 4K Docker
//! arm64 AND on a 16 KiB-page kernel (carrick native16k, real 16K Linux).

#[path = "../slice6/mod.rs"]
mod slice6;

use slice6::{at, close, cut, errno, map, must, new, open, read_at, remove, unmap, write_at};

/// The RUNTIME page size, cached. A hardcoded 4096 made section A2
/// geometry-dependent: on a 16 KiB-page kernel the kernel rounds mremap sizes
/// to page granularity, so grow-4096-to-8192 within one 16K page is a no-op
/// success, not the ENOMEM the 4K layout produces. Building every pattern in
/// runtime-page units keeps each assertion's meaning identical on both
/// geometries. Falls back to 4096 only if sysconf fails — `pagesize_sane`
/// has already reported that divergence by then.
fn page() -> usize {
    static PAGE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *PAGE.get_or_init(|| {
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps > 0 { ps as usize } else { 4096 }
    })
}

fn main() {
    // Sanity: the page size must be a power of two and agree with the
    // AT_PAGESZ auxv entry (we never print the raw value, only whether the
    // geometry is self-consistent — the line is identical on 4K and 16K).
    {
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let auxv = unsafe { libc::getauxval(libc::AT_PAGESZ) };
        let sane = ps > 0 && (ps as u64).is_power_of_two() && ps as u64 == auxv;
        println!("pagesize_sane={sane}");
    }

    section_a_mremap_grow();
    section_a2_mremap_nomaymove();
    section_b_shared_coherence();
    section_c_edges();
}

// ---------------------------------------------------------------------------
// A2 — mremap grow WITHOUT MREMAP_MAYMOVE that cannot extend in place.
//
// One mmap of 3 contiguous pages gives us a region where the page directly
// above page 0 is already mapped (page 1). Asking to grow JUST page 0 to two
// pages WITHOUT MREMAP_MAYMOVE cannot extend in place (page 1 is occupied) and
// must fail with ENOMEM — no MAP_FIXED needed, so this is portable & robust.
// Then growing page 0 WITH MREMAP_MAYMOVE succeeds, preserving its byte.
// ---------------------------------------------------------------------------
fn section_a2_mremap_nomaymove() {
    let base = mmap_anon(page() * 3);
    if base.is_null() {
        println!("a2_mmap_base=ERR:{}", errno());
        return;
    }
    fill_page(base, 0, 0xC1);

    // Grow page 0 (1 page) to 2 pages WITHOUT MAYMOVE → blocked by page 1 → ENOMEM.
    let r = unsafe { libc::mremap(base, page(), page() * 2, 0) };
    println!(
        "a2_grow_nomaymove_enomem={}",
        r == libc::MAP_FAILED && errno() == libc::ENOMEM
    );

    // Grow page 0 WITH MAYMOVE → succeeds and preserves the original byte. The
    // kernel may relocate, so use the returned pointer for the read-back.
    let np = unsafe { libc::mremap(base, page(), page() * 2, libc::MREMAP_MAYMOVE) };
    if np == libc::MAP_FAILED {
        println!("a2_grow_maymove=ERR:{}", errno());
        // base+page1,page2 still mapped; release them.
        unsafe {
            gone((base as *mut u8).add(page()) as *mut _, page() * 2);
        }
    } else {
        println!("a2_grow_maymove_success=true");
        println!(
            "a2_grow_maymove_preserved={}",
            page_first_last_eq(np, 0, 0xC1)
        );
        unsafe {
            gone(np, page() * 2);
            // page1 & page2 of the original region are untouched by the move.
            gone((base as *mut u8).add(page()) as *mut _, page() * 2);
        }
    }
}

// ---------------------------------------------------------------------------
// A — mremap grow preserves ALL pages.
// ---------------------------------------------------------------------------
fn section_a_mremap_grow() {
    // mmap anonymous RW, 2 pages. Fill page i entirely with byte (0xA0 + i).
    let p = mmap_anon(page() * 2);
    if p.is_null() {
        println!("a_mmap_2page=ERR:{}", errno());
        return;
    }
    fill_page(p, 0, 0xA0);
    fill_page(p, 1, 0xA1);

    // mremap to 8 pages (MREMAP_MAYMOVE).
    let np = unsafe { libc::mremap(p, page() * 2, page() * 8, libc::MREMAP_MAYMOVE) };
    if np == libc::MAP_FAILED {
        println!("a_mremap_grow_2to8=ERR:{}", errno());
        return;
    }
    // Verify first AND last byte of EACH original page survived the grow.
    let preserved = page_first_last_eq(np, 0, 0xA0) && page_first_last_eq(np, 1, 0xA1);
    println!("a_grow_all_orig_pages_preserved={}", preserved);

    // Write distinct patterns into the NEW pages (2..8), read them back.
    let mut newpages_ok = true;
    for i in 2..8u8 {
        fill_page(np, i as usize, 0xB0u8.wrapping_add(i));
    }
    for i in 2..8u8 {
        if !page_first_last_eq(np, i as usize, 0xB0u8.wrapping_add(i)) {
            newpages_ok = false;
        }
    }
    println!("a_newpages_readback_ok={}", newpages_ok);

    unsafe { gone(np, page() * 8) };

    // Successive grows 2->4->8->16, re-verifying the original 2 pages each time.
    {
        let mut cur = mmap_anon(page() * 2);
        if cur.is_null() {
            println!("a_repeated_grow=ERR:{}", errno());
        } else {
            fill_page(cur, 0, 0xA0);
            fill_page(cur, 1, 0xA1);
            let mut old_pages = 2usize;
            let mut all_ok = true;
            for &new_pages in &[4usize, 8, 16] {
                let r = unsafe {
                    libc::mremap(
                        cur,
                        page() * old_pages,
                        page() * new_pages,
                        libc::MREMAP_MAYMOVE,
                    )
                };
                if r == libc::MAP_FAILED {
                    all_ok = false;
                    println!("a_repeated_grow_step=ERR:{}", errno());
                    break;
                }
                cur = r;
                old_pages = new_pages;
                if !(page_first_last_eq(cur, 0, 0xA0) && page_first_last_eq(cur, 1, 0xA1)) {
                    all_ok = false;
                }
            }
            println!("a_mremap_repeated_grow_preserved={}", all_ok);

            // mremap SHRINK 16 -> 2 pages.
            let r =
                unsafe { libc::mremap(cur, page() * old_pages, page() * 2, libc::MREMAP_MAYMOVE) };
            if r == libc::MAP_FAILED {
                println!("a_shrink_16to2=ERR:{}", errno());
            } else {
                println!("a_shrink_16to2_rc_success=true");
                let intact = page_first_last_eq(r, 0, 0xA0) && page_first_last_eq(r, 1, 0xA1);
                println!("a_shrink_remaining_pages_intact={}", intact);
                unsafe { gone(r, page() * 2) };
            }
        }
    }
}

// ---------------------------------------------------------------------------
// B — MAP_SHARED file mapping coherence (the key apt-relevant edges).
// ---------------------------------------------------------------------------
fn section_b_shared_coherence() {
    let path = at("mm_shared");
    let file = new(&path);
    let len = page() * 2;
    cut(file, len);
    let both = libc::PROT_READ | libc::PROT_WRITE;
    let one = map(file, 0, len, both, libc::MAP_SHARED);
    let put = |at: usize, bytes: &[u8; 16]| unsafe {
        one.add(at).cast::<[u8; 16]>().write_volatile(*bytes)
    };
    let sync = || unsafe { must(libc::msync(one.cast(), len, libc::MS_SYNC)) };
    // 1) Through the mapping, and then from the file.
    put(0, b"MARKER_A__012345");
    sync();
    println!(
        "b_mmap_shared_write_visible_via_read={}",
        read_at(file, 16, 0) == b"MARKER_A__012345"
    );
    // 2) Into the file, and then through the mapping.
    write_at(file, b"MARKER_B__abcdef", page());
    let there = unsafe { one.add(page()).cast::<[u8; 16]>().read_volatile() };
    println!(
        "b_file_write_visible_via_mmap={}",
        &there == b"MARKER_B__abcdef"
    );
    // 3) Through one mapping, and then through another, of a file that was opened again.
    let again = open(&path, libc::O_RDWR);
    let other = map(again, 0, len, both, libc::MAP_SHARED);
    put(0, b"MARKER_C__XYZ789");
    let there = unsafe { other.cast::<[u8; 16]>().read_volatile() };
    println!(
        "b_two_shared_maps_coherent={}",
        &there == b"MARKER_C__XYZ789"
    );
    unmap(other, len);
    close(again);
    // 4) Without `msync`, and after the mapping has gone.
    put(32, b"MARKER_D__UVW123");
    println!(
        "b_shared_write_visible_without_msync={}",
        read_at(file, 16, 32) == b"MARKER_D__UVW123"
    );
    unmap(one, len);
    println!(
        "b_shared_write_survives_munmap={}",
        read_at(file, 16, 32) == b"MARKER_D__UVW123"
    );
    close(file);
    remove(&path);
}
// ---------------------------------------------------------------------------
// C — basic edges.
// ---------------------------------------------------------------------------
fn section_c_edges() {
    // mmap with length 0 -> EINVAL.
    {
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                0,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            println!("c_mmap_len0=ERR:{}", errno());
        } else {
            // Should not happen on Linux; report so the diff catches it.
            println!("c_mmap_len0=UNEXPECTED_OK");
            unsafe { gone(p, page()) };
        }
    }

    // MAP_FIXED is fragile — SKIP (documented).

    // mmap(PROT_NONE) a page, mprotect to RW, write+read.
    {
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page(),
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            println!("c_mmap_protnone=ERR:{}", errno());
        } else {
            let rc = unsafe { libc::mprotect(p, page(), libc::PROT_READ | libc::PROT_WRITE) };
            if rc != 0 {
                println!("c_mprotect_rw=ERR:{}", errno());
            } else {
                println!("c_mprotect_rw_rc_success=true");
                let b = p as *mut u8;
                unsafe {
                    *b = 0x7e;
                    *b.add(page() - 1) = 0x7f;
                }
                let ok = unsafe { *b == 0x7e && *b.add(page() - 1) == 0x7f };
                println!("c_protnone_then_rw_readback_ok={}", ok);
            }
            unsafe { gone(p, page()) };
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

/// mmap an anonymous RW region of `len` bytes; returns null on failure.
fn mmap_anon(len: usize) -> *mut libc::c_void {
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        std::ptr::null_mut()
    } else {
        p
    }
}

/// `munmap`, and it has to go well.
unsafe fn gone(at: *mut libc::c_void, len: usize) {
    must(libc::munmap(at, len));
}
/// Fill page `idx` of mapping `base` entirely with `byte`.
fn fill_page(base: *mut libc::c_void, idx: usize, byte: u8) {
    let p = unsafe { (base as *mut u8).add(idx * page()) };
    unsafe {
        std::ptr::write_bytes(p, byte, page());
    }
}

/// True iff the first AND last byte of page `idx` equal `byte`.
fn page_first_last_eq(base: *mut libc::c_void, idx: usize, byte: u8) -> bool {
    let p = unsafe { (base as *const u8).add(idx * page()) };
    unsafe { *p == byte && *p.add(page() - 1) == byte }
}
