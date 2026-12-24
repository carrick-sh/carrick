//! The heap can grow far: brk(2). Each new page can be read and written at once, and holds zeros, also where the heap
//! has shrunk before and grows again.
//!
//! The old carrick had memory only for the first 4 MiB on one of its hosts, and a program that went further died there.
//! This grows the heap by 32 MiB and looks at a byte every 64 KiB. Then it writes a pattern, reads it back, shrinks the
//! heap to where it began, and grows it again.
//!
//! It makes the call itself, because musl's `sbrk` refuses every growth. It prints with `write` from fixed strings, so
//! that nothing else moves the end of the heap meanwhile.

use std::os::raw::c_void;

const GROW: usize = 32 * 1024 * 1024; // 32 MiB — well past the 4 MiB prefix
const STEP: usize = 64 * 1024; // touch cadence

fn emit(s: &'static str) {
    unsafe {
        libc::write(1, s.as_ptr() as *const c_void, s.len());
    }
}

fn line(key: &'static str, ok: bool) {
    emit(key);
    emit(if ok { "=true\n" } else { "=false\n" });
}

/// Raw brk(2): returns the (possibly unchanged) break — NOT the libc -1/0
/// convention. `brk(0)` queries the current break.
fn brk(addr: u64) -> u64 {
    unsafe { libc::syscall(libc::SYS_brk, addr) as u64 }
}

fn main() {
    let initial = brk(0);
    line("brk_initial_nonzero", initial != 0);

    let target = initial + GROW as u64;
    let grown = brk(target);
    line("brk_grow_32mib", grown == target);
    if grown != target {
        unsafe { libc::_exit(1) };
    }

    let base = initial as *mut u8;

    // First touch ascending: every 64 KiB plus the very last byte must read 0.
    // (On the broken backend the READ at initial+4MiB already SIGSEGVs here.)
    let mut zero_ok = true;
    let mut off = 0usize;
    while off < GROW {
        if unsafe { base.add(off).read_volatile() } != 0 {
            zero_ok = false;
        }
        off += STEP;
    }
    if unsafe { base.add(GROW - 1).read_volatile() } != 0 {
        zero_ok = false;
    }
    line("grow_zero_fill", zero_ok);

    // Write a pattern over the same cadence and read it back.
    off = 0;
    while off < GROW {
        unsafe { base.add(off).write_volatile(0xA5) };
        off += STEP;
    }
    unsafe { base.add(GROW - 1).write_volatile(0xA5) };
    let mut rw_ok = true;
    off = 0;
    while off < GROW {
        if unsafe { base.add(off).read_volatile() } != 0xA5 {
            rw_ok = false;
        }
        off += STEP;
    }
    if unsafe { base.add(GROW - 1).read_volatile() } != 0xA5 {
        rw_ok = false;
    }
    line("grow_write_readback", rw_ok);

    // Shrink back to OUR initial break (never below: the allocator's arena is
    // under it), then regrow and prove the range is touchable again.
    let shrunk = brk(initial);
    line("brk_shrink", shrunk == initial);
    let regrown = brk(target);
    line("brk_regrow", regrown == target);

    let mut regrow_zero_ok = true;
    off = 0;
    while off < GROW {
        if unsafe { base.add(off).read_volatile() } != 0 {
            regrow_zero_ok = false;
        }
        off += STEP;
    }
    if unsafe { base.add(GROW - 1).read_volatile() } != 0 {
        regrow_zero_ok = false;
    }
    line("regrow_zero_fill", regrow_zero_ok);

    off = 0;
    while off < GROW {
        unsafe { base.add(off).write_volatile(0x5A) };
        off += STEP;
    }
    let mut re_ok = true;
    off = 0;
    while off < GROW {
        if unsafe { base.add(off).read_volatile() } != 0x5A {
            re_ok = false;
        }
        off += STEP;
    }
    line("regrow_write_readback", re_ok);

    emit("brkheapgrow=done\n");
    unsafe { libc::_exit(0) };
}
