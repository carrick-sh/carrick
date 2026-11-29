//! Witness fixture for #3299: a store to a mapping whose protection forbids
//! writing must fault with `SIGSEGV`/`SEGV_ACCERR` at the stored address,
//! including where the mapping is served through a host alias (a shared or
//! high-VA mapping). argv[1] names the shape:
//!
//! - `shared-read`: `mmap(hint, PROT_READ, MAP_SHARED|MAP_ANONYMOUS)`;
//! - `shared-downgrade`: the same mapping created read/write, stored to,
//!   then `mprotect(PROT_READ)`;
//! - `shared-reserve-read`: a `PROT_NONE` shared reservation whose head is
//!   committed by `mprotect(PROT_READ)`;
//! - `private-read`, `private-downgrade`, `private-reserve-read`: the same
//!   three with `MAP_PRIVATE|MAP_ANONYMOUS`;
//! - `shared-upgrade` (the converse): a shared `PROT_READ` page widened by
//!   `mprotect(PROT_READ|PROT_WRITE)` takes the store; it prints
//!   `shared-upgrade placed=<hint|other> stored value=90` and exits 0.
//!
//! The shape may instead be fixed at compile time through the
//! `READ_ONLY_ALIAS_SHAPE` environment variable, for harnesses with no argv.
//!
//! The store's `SIGSEGV` handler prints one line, then `_exit(0)`s on
//! Linux's answer (2: another signal, 3: another `si_code`, 4: another
//! `si_addr`, 5: the store landed):
//! `<shape> placed=<hint|other> signo=11 code=2 at_target=1 value=<byte>`,
//! where `value` is the target byte read back inside the handler (the store
//! must not have landed). A store that completes prints `<shape> STORED` and
//! exits 1. The line is the same on Linux for every shape.

use std::io::Write;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

const PROT_NONE: i32 = 0;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 0x01;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FAILED: usize = usize::MAX;
const SIGSEGV: i32 = 11;
const SA_SIGINFO: i32 = 4;
const SEGV_ACCERR: i32 = 2;
const PAGE: usize = 4096;

/// Above `LINUX_HIGH_VA_THRESHOLD` (1 TiB) and below both ISAs' user ends,
/// so a free hint is served by the host alias path where one exists.
const HINT: usize = 0x2100_0000_0000;
const RESERVE: usize = 16 * PAGE;
/// The byte written before a downgrade; the faulting store writes `STORE`.
const BEFORE: u8 = 0x11;
const STORE: u8 = 0x5a;

/// musl's `struct sigaction` on aarch64 and x86_64.
#[repr(C)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: [u64; 16],
    sa_flags: i32,
    sa_restorer: usize,
}

/// The leading fields of `siginfo_t` (`si_addr` sits at offset 16).
#[repr(C)]
struct SigInfo {
    si_signo: i32,
    si_errno: i32,
    si_code: i32,
    _pad: i32,
    si_addr: usize,
}

extern "C" {
    fn mmap(addr: *mut u8, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut u8;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn write(fd: i32, buf: *const u8, len: usize) -> isize;
    fn _exit(code: i32) -> !;
}

static TARGET: AtomicUsize = AtomicUsize::new(0);
static PLACED_AT_HINT: AtomicU8 = AtomicU8::new(0);
static SHAPE: AtomicUsize = AtomicUsize::new(0);
const SHAPES: [&str; 7] = [
    "shared-read",
    "shared-downgrade",
    "shared-reserve-read",
    "private-read",
    "private-downgrade",
    "private-reserve-read",
    "shared-upgrade",
];

/// Append `value` in decimal to `buf` at `at`; returns the new end.
fn put_decimal(buf: &mut [u8], mut at: usize, value: u64) -> usize {
    let mut digits = [0_u8; 20];
    let mut n = 0;
    let mut v = value;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        buf[at] = digits[n];
        at += 1;
    }
    at
}

fn put(buf: &mut [u8], at: usize, text: &[u8]) -> usize {
    buf[at..at + text.len()].copy_from_slice(text);
    at + text.len()
}

/// Async-signal-safe: formats into a stack buffer and `write`s it.
extern "C" fn on_segv(signo: i32, info: *const SigInfo, _context: *mut u8) {
    // SAFETY: the kernel passes a valid `siginfo_t` to an SA_SIGINFO handler.
    let info = unsafe { &*info };
    let target = TARGET.load(Ordering::SeqCst);
    // SAFETY: the target page is mapped readable in every shape.
    let value = unsafe { (target as *const u8).read_volatile() };
    let mut line = [0_u8; 160];
    let mut at = put(&mut line, 0, SHAPES[SHAPE.load(Ordering::SeqCst)].as_bytes());
    at = put(&mut line, at, b" placed=");
    at = put(
        &mut line,
        at,
        if PLACED_AT_HINT.load(Ordering::SeqCst) == 1 {
            b"hint"
        } else {
            b"other"
        },
    );
    at = put(&mut line, at, b" signo=");
    at = put_decimal(&mut line, at, signo as u64);
    at = put(&mut line, at, b" code=");
    at = put_decimal(&mut line, at, info.si_code as u64);
    at = put(&mut line, at, b" at_target=");
    at = put_decimal(&mut line, at, u64::from(info.si_addr == target));
    at = put(&mut line, at, b" value=");
    at = put_decimal(&mut line, at, u64::from(value));
    at = put(&mut line, at, b"\n");
    // Linux's answer exits 0; each other ending has its own status.
    let status = if info.si_signo != SIGSEGV {
        2
    } else if info.si_code != SEGV_ACCERR {
        3
    } else if info.si_addr != target {
        4
    } else if value == STORE {
        5
    } else {
        0
    };
    // SAFETY: plain writes of a stack buffer, then process exit.
    unsafe {
        write(1, line.as_ptr(), at);
        _exit(status);
    }
}

fn map(addr: usize, len: usize, prot: i32, flags: i32, fd: i32) -> usize {
    // SAFETY: a fresh mapping at a free hint; no Rust object lives there.
    let got = unsafe { mmap(addr as *mut u8, len, prot, flags, fd, 0) } as usize;
    assert_ne!(got, MAP_FAILED, "mmap({addr:#x}, {len:#x}, {prot}, {flags:#x}) failed");
    got
}

fn protect(addr: usize, len: usize, prot: i32) {
    // SAFETY: `addr` names a mapping this process made above.
    let rc = unsafe { mprotect(addr as *mut u8, len, prot) };
    assert_eq!(rc, 0, "mprotect({addr:#x}, {len:#x}, {prot})");
}

/// Write `value` at `addr` through a volatile store.
fn store(addr: usize, value: u8) {
    // SAFETY: the caller names a page of a mapping made above.
    unsafe { (addr as *mut u8).write_volatile(value) };
}

fn main() {
    // A harness with no argv (the x86 KVM pool) bakes the shape in at
    // compile time instead.
    let shape = std::env::args()
        .nth(1)
        .or_else(|| option_env!("READ_ONLY_ALIAS_SHAPE").map(str::to_owned))
        .expect("argv[1] or READ_ONLY_ALIAS_SHAPE names the shape");
    let index = SHAPES
        .iter()
        .position(|s| *s == shape)
        .unwrap_or_else(|| panic!("unknown shape {}", shape));
    SHAPE.store(index, Ordering::SeqCst);
    let action = SigAction {
        sa_sigaction: on_segv as *const () as usize,
        sa_mask: [0; 16],
        sa_flags: SA_SIGINFO,
        sa_restorer: 0,
    };
    // SAFETY: installs a handler that only formats, writes and exits.
    let rc = unsafe { sigaction(SIGSEGV, &action, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "sigaction(SIGSEGV)");

    let anon = |sharing: i32| MAP_ANONYMOUS | sharing;
    let base = match shape.as_str() {
        "shared-read" => map(HINT, PAGE, PROT_READ, anon(MAP_SHARED), -1),
        "private-read" => map(HINT, PAGE, PROT_READ, anon(MAP_PRIVATE), -1),
        "shared-downgrade" | "private-downgrade" => {
            let sharing = if shape.starts_with("shared") {
                MAP_SHARED
            } else {
                MAP_PRIVATE
            };
            let base = map(HINT, PAGE, PROT_READ | PROT_WRITE, anon(sharing), -1);
            store(base, BEFORE);
            protect(base, PAGE, PROT_READ);
            base
        }
        "shared-reserve-read" | "private-reserve-read" => {
            let sharing = if shape.starts_with("shared") {
                MAP_SHARED
            } else {
                MAP_PRIVATE
            };
            let base = map(HINT, RESERVE, PROT_NONE, anon(sharing), -1);
            protect(base, PAGE, PROT_READ);
            base
        }
        "shared-upgrade" => {
            let base = map(HINT, PAGE, PROT_READ, anon(MAP_SHARED), -1);
            protect(base, PAGE, PROT_READ | PROT_WRITE);
            store(base, STORE);
            // SAFETY: the page was just made readable and writable.
            let value = unsafe { (base as *const u8).read_volatile() };
            let placed = if base == HINT { "hint" } else { "other" };
            let mut out = std::io::stdout().lock();
            writeln!(out, "{} placed={} stored value={}", shape, placed, value).expect("write line");
            drop(out);
            std::process::exit(0);
        }
        _ => unreachable!(),
    };
    PLACED_AT_HINT.store(u8::from(base == HINT), Ordering::SeqCst);
    TARGET.store(base, Ordering::SeqCst);
    store(base, STORE);
    let mut out = std::io::stdout().lock();
    writeln!(out, "{shape} STORED").expect("write line");
    drop(out);
    std::process::exit(1);
}
