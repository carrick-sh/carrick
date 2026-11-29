//! Soft-lane fixture for #2976: an anonymous private mapping placed by a
//! hint above 1 TiB (the shape Go's heap reservations take on arm64), then
//! touched. argv[1] names the shape:
//!
//! - `rw`: `mmap(hint, PROT_READ|PROT_WRITE)`, then store and load;
//! - `reserve-fixed`: `mmap(hint, PROT_NONE)`, then
//!   `mmap(MAP_FIXED, PROT_READ|PROT_WRITE)` over its head, then store;
//! - `reserve-mprotect`: `mmap(hint, PROT_NONE)`, then `mprotect` its head
//!   read/write, then store;
//! - `remap-zero`: `rw`, store 0x77, `munmap` the whole mapping, map it
//!   again at the same hint: the page must read zero before the store;
//! - `dontneed-zero`: `rw`, store 0x77, `madvise(MADV_DONTNEED)` the page:
//!   it must read zero before the store;
//! - `fixed-over-written`: `rw`, store 0x77, then `mmap(MAP_FIXED,
//!   PROT_READ|PROT_WRITE)` over the whole mapping: the page must read zero;
//! - `mremap-partial`: `rw`, store 0x77 to one page only, then
//!   `mremap(MREMAP_MAYMOVE|MREMAP_FIXED)` that page and the untouched page
//!   after it onto a mapping the kernel placed: the destination reads 0x77 then zero, and
//!   the vacated source, mapped again with `MAP_FIXED`, reads zero;
//! - `mremap-dontunmap`: `rw`, store 0x77, then
//!   `mremap(MREMAP_MAYMOVE|MREMAP_DONTUNMAP)` the page: the new page reads
//!   0x77 and the kept source page reads zero;
//! - `churn`: 256 rounds of `rw` that store to two pages and then unmap
//!   the mapping, every other round after `madvise(MADV_DONTNEED)` of both
//!   pages; each round's pages must read zero first. Then `rw`.
//!
//! It prints one line with the address the kernel chose and the value it
//! read back, and exits 0. On Linux every shape prints `value=0x5a`.

use std::io::Write;

const PROT_NONE: i32 = 0;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_PRIVATE: i32 = 0x02;
const MAP_FIXED: i32 = 0x10;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FAILED: usize = usize::MAX;
const MADV_DONTNEED: i32 = 4;
const MREMAP_MAYMOVE: i32 = 1;
const MREMAP_FIXED: i32 = 2;
const MREMAP_DONTUNMAP: i32 = 4;
const PAGE: usize = 4096;

/// Above `LINUX_HIGH_VA_THRESHOLD` (1 TiB) and below the 48-bit user end.
const HINT: usize = 0x6415_3400_0000;
const RESERVE: usize = 64 << 20;
const COMMIT: usize = 16 << 20;
/// The faulting page's offset in the go-hello run (`0x641534cef000`).
const TOUCH: usize = 0xcef000;

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn madvise(addr: *mut u8, len: usize, advice: i32) -> i32;
    fn mremap(old: *mut u8, old_len: usize, new_len: usize, flags: i32, ...) -> *mut u8;
}

/// Read the byte at `addr`.
fn peek(addr: usize) -> u8 {
    // SAFETY: every caller passes an address inside a live readable mapping.
    unsafe { (addr as *const u8).read_volatile() }
}

/// Store `value` at `addr`.
fn poke(addr: usize, value: u8) {
    // SAFETY: every caller passes an address inside a live writable mapping.
    unsafe { (addr as *mut u8).write_volatile(value) }
}

fn map(addr: usize, len: usize, prot: i32, flags: i32) -> usize {
    // SAFETY: an anonymous private mapping at a hint, or MAP_FIXED over a
    // range this process reserved above; no Rust object lives there.
    let got = unsafe {
        mmap(
            addr as *mut u8,
            len,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS | flags,
            -1,
            0,
        )
    };
    let got = got as usize;
    assert_ne!(
        got,
        MAP_FAILED,
        "mmap({addr:#x}, {len:#x}, {prot}, {flags:#x}) failed: errno={}",
        errno()
    );
    got
}

/// The calling thread's errno, as a number (the oracle compares numbers).
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn main() {
    let shape = std::env::args().nth(1).expect("argv[1] names the shape");
    let base = match shape.as_str() {
        "rw" => map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0),
        "reserve-fixed" => {
            let base = map(HINT, RESERVE, PROT_NONE, 0);
            assert_eq!(map(base, COMMIT, PROT_READ | PROT_WRITE, MAP_FIXED), base);
            base
        }
        "reserve-mprotect" => {
            let base = map(HINT, RESERVE, PROT_NONE, 0);
            // SAFETY: the head of the reservation made above.
            let rc = unsafe { mprotect(base as *mut u8, COMMIT, PROT_READ | PROT_WRITE) };
            assert_eq!(rc, 0, "mprotect of the reservation's head");
            base
        }
        "remap-zero" => {
            let base = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
            // SAFETY: `base + TOUCH` lies in the read/write mapping above.
            unsafe { ((base + TOUCH) as *mut u8).write_volatile(0x77) };
            // SAFETY: the whole mapping made above; nothing refers to it.
            assert_eq!(unsafe { munmap(base as *mut u8, RESERVE) }, 0, "munmap");
            let again = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
            // SAFETY: the fresh read/write mapping at the same hint.
            let stale = unsafe { ((again + TOUCH) as *const u8).read_volatile() };
            assert_eq!(stale, 0, "remap-zero: a fresh mapping kept the old byte");
            again
        }
        "dontneed-zero" => {
            let base = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
            let page = (base + TOUCH) as *mut u8;
            // SAFETY: `page` lies in the read/write mapping above.
            unsafe { page.write_volatile(0x77) };
            // SAFETY: one page of the private mapping above.
            assert_eq!(unsafe { madvise(page, 4096, MADV_DONTNEED) }, 0, "madvise");
            // SAFETY: the same page, still mapped read/write.
            let stale = unsafe { page.read_volatile() };
            assert_eq!(stale, 0, "dontneed-zero: MADV_DONTNEED kept the old byte");
            base
        }
        "fixed-over-written" => {
            let base = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
            poke(base + TOUCH, 0x77);
            assert_eq!(map(base, RESERVE, PROT_READ | PROT_WRITE, MAP_FIXED), base);
            let stale = peek(base + TOUCH);
            assert_eq!(stale, 0, "fixed-over-written: MAP_FIXED kept the old byte");
            base
        }
        "mremap-partial" => {
            let base = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
            poke(base + TOUCH, 0x77);
            // A destination the kernel placed (the soft root's own arena,
            // below the high hint); the move replaces it.
            let low = map(0, 2 * PAGE, PROT_READ | PROT_WRITE, 0);
            // SAFETY: two pages of the mapping above (only the first was
            // touched) moved over the low mapping this process owns.
            let moved = unsafe {
                mremap(
                    (base + TOUCH) as *mut u8,
                    2 * PAGE,
                    2 * PAGE,
                    MREMAP_MAYMOVE | MREMAP_FIXED,
                    low as *mut u8,
                )
            } as usize;
            assert_eq!(
                moved,
                low,
                "mremap-partial: mremap returned {moved:#x} errno={}",
                errno()
            );
            assert_eq!(peek(low), 0x77, "mremap-partial: the touched page lost its byte");
            assert_eq!(peek(low + PAGE), 0, "mremap-partial: the untouched page is not zero");
            // The source left a hole: map it again; it reads zero.
            assert_eq!(
                map(base + TOUCH, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_FIXED),
                base + TOUCH
            );
            assert_eq!(peek(base + TOUCH), 0, "mremap-partial: the source kept its byte");
            base
        }
        "mremap-dontunmap" => {
            let base = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
            poke(base + TOUCH, 0x77);
            // SAFETY: one touched page of the private mapping above.
            let moved = unsafe {
                mremap(
                    (base + TOUCH) as *mut u8,
                    PAGE,
                    PAGE,
                    MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
                    // No MREMAP_FIXED: the kernel still reads a new address.
                    core::ptr::null_mut::<u8>(),
                )
            } as usize;
            assert_ne!(moved, MAP_FAILED, "mremap-dontunmap failed: errno={}", errno());
            assert_ne!(moved, base + TOUCH, "mremap-dontunmap did not move");
            assert_eq!(peek(moved), 0x77, "mremap-dontunmap: the moved page lost its byte");
            assert_eq!(peek(base + TOUCH), 0, "mremap-dontunmap: the kept source is not zero");
            base
        }
        "churn" => {
            for round in 0..256 {
                let base = map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0);
                assert_eq!(base, HINT, "churn: the free high hint was not honoured");
                for page in [base + TOUCH, base + TOUCH + PAGE] {
                    assert_eq!(peek(page), 0, "churn: a fresh page kept an old byte");
                    poke(page, 0x77);
                }
                if round % 2 == 1 {
                    // SAFETY: two pages of the private mapping above.
                    let rc = unsafe { madvise((base + TOUCH) as *mut u8, 2 * PAGE, MADV_DONTNEED) };
                    assert_eq!(rc, 0, "churn: madvise");
                    assert_eq!(peek(base + TOUCH + PAGE), 0, "churn: MADV_DONTNEED kept a byte");
                }
                // SAFETY: the whole mapping made above; nothing refers to it.
                assert_eq!(unsafe { munmap(base as *mut u8, RESERVE) }, 0, "churn: munmap");
            }
            map(HINT, RESERVE, PROT_READ | PROT_WRITE, 0)
        }
        other => panic!("unknown shape {other}"),
    };
    // A free hint in a fresh process: Linux places the mapping exactly there.
    assert_eq!(base, HINT, "{shape}: the free high hint was not honoured");
    let target = (base + TOUCH) as *mut u8;
    // SAFETY: `target` lies in the read/write head committed above.
    let value = unsafe {
        target.write_volatile(0x5a);
        target.read_volatile()
    };
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "{shape} hint={HINT:#x} base={base:#x} value={value:#x}"
    )
    .expect("write line");
}
