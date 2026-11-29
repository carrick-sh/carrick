//! Soft-lane fixture for #2976: an anonymous private mapping placed by a
//! hint above 1 TiB (the shape Go's heap reservations take on arm64), then
//! touched. argv[1] names the shape:
//!
//! - `rw`: `mmap(hint, PROT_READ|PROT_WRITE)`, then store and load;
//! - `reserve-fixed`: `mmap(hint, PROT_NONE)`, then
//!   `mmap(MAP_FIXED, PROT_READ|PROT_WRITE)` over its head, then store;
//! - `reserve-mprotect`: `mmap(hint, PROT_NONE)`, then `mprotect` its head
//!   read/write, then store.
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

/// Above `LINUX_HIGH_VA_THRESHOLD` (1 TiB) and below the 48-bit user end.
const HINT: usize = 0x6415_3400_0000;
const RESERVE: usize = 64 << 20;
const COMMIT: usize = 16 << 20;
/// The faulting page's offset in the go-hello run (`0x641534cef000`).
const TOUCH: usize = 0xcef000;

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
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
        got, MAP_FAILED,
        "mmap({addr:#x}, {len:#x}, {prot}, {flags:#x}) failed"
    );
    got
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
