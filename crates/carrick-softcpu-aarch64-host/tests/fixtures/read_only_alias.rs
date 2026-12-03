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
const SEGV_MAPERR: i32 = 1;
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
    fn munmap(addr: *mut u8, len: usize) -> i32;
    fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn write(fd: i32, buf: *const u8, len: usize) -> isize;
    fn _exit(code: i32) -> !;
}

static TARGET: AtomicUsize = AtomicUsize::new(0);
static PLACED_AT_HINT: AtomicU8 = AtomicU8::new(0);
static SHAPE: AtomicUsize = AtomicUsize::new(0);
static RESUME_MODE: AtomicU8 = AtomicU8::new(0);
static RESUME_SHARING: AtomicU8 = AtomicU8::new(0);
static CAUGHT_COUNT: AtomicUsize = AtomicUsize::new(0);
static CAUGHT_SIGNO: AtomicUsize = AtomicUsize::new(0);
static CAUGHT_CODE: AtomicUsize = AtomicUsize::new(0);
static CAUGHT_AT_TARGET: AtomicU8 = AtomicU8::new(0);
const RESUME_NONE: u8 = 0;
const RESUME_MPROTECT_RW: u8 = 1;
const RESUME_MMAP_FIXED_RW: u8 = 2;
const SHAPES: [&str; 15] = [
    "shared-read",
    "shared-downgrade",
    "shared-reserve-read",
    "private-read",
    "private-downgrade",
    "private-reserve-read",
    "shared-upgrade",
    "shared-downgrade-resume",
    "shared-prot-none-resume",
    "shared-unmapped-maperr-resume",
    "private-downgrade-resume",
    "private-prot-none-resume",
    "private-unmapped-maperr-resume",
    "shared-downgrade-default",
    "shared-prot-none-default",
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

/// Async-signal-safe: formats into a stack buffer and `write`s it, or repairs
/// the faulting mapping and returns via `rt_sigreturn` for resume shapes.
extern "C" fn on_segv(signo: i32, info: *const SigInfo, _context: *mut u8) {
    // SAFETY: the kernel passes a valid `siginfo_t` to an SA_SIGINFO handler.
    let info = unsafe { &*info };
    let target = TARGET.load(Ordering::SeqCst);
    let resume_mode = RESUME_MODE.load(Ordering::SeqCst);
    if resume_mode != RESUME_NONE {
        let count = CAUGHT_COUNT.fetch_add(1, Ordering::SeqCst) + 1;
        if count > 1 {
            // Guard against an infinite fault loop if the repair did not take.
            unsafe { _exit(6) };
        }
        CAUGHT_SIGNO.store(info.si_signo as usize, Ordering::SeqCst);
        CAUGHT_CODE.store(info.si_code as usize, Ordering::SeqCst);
        CAUGHT_AT_TARGET.store(u8::from(info.si_addr == target), Ordering::SeqCst);
        if resume_mode == RESUME_MPROTECT_RW {
            // SAFETY: `target` is a live mapping created by this process.
            let rc = unsafe { mprotect(target as *mut u8, PAGE, PROT_READ | PROT_WRITE) };
            if rc != 0 {
                unsafe { _exit(7) };
            }
        } else if resume_mode == RESUME_MMAP_FIXED_RW {
            let sharing = i32::from(RESUME_SHARING.load(Ordering::SeqCst));
            // SAFETY: `target` was just unmapped by this process; remap it
            // writable at the free hint (avoiding `MAP_FIXED` so x86 CPL0 and
            // arm64 both serve it cleanly).
            let got = unsafe {
                mmap(
                    target as *mut u8,
                    PAGE,
                    PROT_READ | PROT_WRITE,
                    MAP_ANONYMOUS | sharing,
                    -1,
                    0,
                )
            } as usize;
            if got != target {
                unsafe { _exit(8) };
            }
        }
        return;
    }
    // SAFETY: the target page is mapped readable in every non-resume shape.
    let value = unsafe { (target as *const u8).read_volatile() };
    let mut line = [0_u8; 160];
    let mut at = put(
        &mut line,
        0,
        SHAPES[SHAPE.load(Ordering::SeqCst)].as_bytes(),
    );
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
    assert_ne!(
        got, MAP_FAILED,
        "mmap({addr:#x}, {len:#x}, {prot}, {flags:#x}) failed"
    );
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
    let action = if shape.ends_with("-default") {
        // Rust's std startup installs an SA_ONSTACK SIGSEGV stack-overflow
        // handler; explicitly restore SIG_DFL so default-action shapes test
        // Linux's default SIGSEGV termination directly.
        SigAction {
            sa_sigaction: 0, // SIG_DFL
            sa_mask: [0; 16],
            sa_flags: 0,
            sa_restorer: 0,
        }
    } else {
        SigAction {
            sa_sigaction: on_segv as *const () as usize,
            sa_mask: [0; 16],
            sa_flags: SA_SIGINFO,
            sa_restorer: 0,
        }
    };
    // SAFETY: installs either SIG_DFL or a handler that only formats, writes and exits.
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
        "shared-downgrade-resume" | "private-downgrade-resume" => {
            let sharing = if shape.starts_with("shared") {
                MAP_SHARED
            } else {
                MAP_PRIVATE
            };
            RESUME_MODE.store(RESUME_MPROTECT_RW, Ordering::SeqCst);
            let base = map(HINT, PAGE, PROT_READ | PROT_WRITE, anon(sharing), -1);
            store(base, BEFORE);
            protect(base, PAGE, PROT_READ);
            base
        }
        "shared-prot-none-resume" | "private-prot-none-resume" => {
            let sharing = if shape.starts_with("shared") {
                MAP_SHARED
            } else {
                MAP_PRIVATE
            };
            RESUME_MODE.store(RESUME_MPROTECT_RW, Ordering::SeqCst);
            map(HINT, PAGE, PROT_NONE, anon(sharing), -1)
        }
        "shared-unmapped-maperr-resume" | "private-unmapped-maperr-resume" => {
            let sharing = if shape.starts_with("shared") {
                MAP_SHARED
            } else {
                MAP_PRIVATE
            };
            RESUME_MODE.store(RESUME_MMAP_FIXED_RW, Ordering::SeqCst);
            RESUME_SHARING.store(sharing as u8, Ordering::SeqCst);
            let base = map(HINT, PAGE, PROT_READ | PROT_WRITE, anon(sharing), -1);
            // SAFETY: `base` was just mapped above; unmap it so the store faults MAPERR.
            let rc = unsafe { munmap(base as *mut u8, PAGE) };
            assert_eq!(rc, 0, "munmap({base:#x}, {PAGE:#x})");
            base
        }
        "shared-downgrade-default" => {
            let base = map(HINT, PAGE, PROT_READ | PROT_WRITE, anon(MAP_SHARED), -1);
            store(base, BEFORE);
            protect(base, PAGE, PROT_READ);
            base
        }
        "shared-prot-none-default" => map(HINT, PAGE, PROT_NONE, anon(MAP_SHARED), -1),
        "shared-upgrade" => {
            let base = map(HINT, PAGE, PROT_READ, anon(MAP_SHARED), -1);
            protect(base, PAGE, PROT_READ | PROT_WRITE);
            store(base, STORE);
            // SAFETY: the page was just made readable and writable.
            let value = unsafe { (base as *const u8).read_volatile() };
            let placed = if base == HINT { "hint" } else { "other" };
            let mut out = std::io::stdout().lock();
            writeln!(out, "{} placed={} stored value={}", shape, placed, value)
                .expect("write line");
            drop(out);
            std::process::exit(0);
        }
        _ => unreachable!(),
    };
    PLACED_AT_HINT.store(u8::from(base == HINT), Ordering::SeqCst);
    TARGET.store(base, Ordering::SeqCst);
    store(base, STORE);
    if RESUME_MODE.load(Ordering::SeqCst) != RESUME_NONE {
        // SAFETY: the handler repaired `base` to PROT_READ|PROT_WRITE before returning.
        let value = unsafe { (base as *const u8).read_volatile() };
        let placed = if base == HINT { "hint" } else { "other" };
        let caught = CAUGHT_COUNT.load(Ordering::SeqCst);
        let signo = CAUGHT_SIGNO.load(Ordering::SeqCst) as i32;
        let code = CAUGHT_CODE.load(Ordering::SeqCst) as i32;
        let at_target = CAUGHT_AT_TARGET.load(Ordering::SeqCst);
        let mut out = std::io::stdout().lock();
        writeln!(
            out,
            "{shape} placed={placed} caught={caught} signo={signo} code={code} at_target={at_target} value={value}"
        )
        .expect("write line");
        drop(out);
        let expected_code = if shape.ends_with("maperr-resume") {
            SEGV_MAPERR
        } else {
            SEGV_ACCERR
        };
        let status = if caught != 1 {
            1
        } else if signo != SIGSEGV {
            2
        } else if code != expected_code {
            3
        } else if at_target != 1 {
            4
        } else if value != STORE {
            5
        } else {
            0
        };
        std::process::exit(status);
    }
    let mut out = std::io::stdout().lock();
    writeln!(out, "{shape} STORED").expect("write line");
    drop(out);
    std::process::exit(1);
}
