#![no_std]
#![no_main]
//! A spike: writes a million lines, and says on standard error what each write cost in cycles.
use core::{arch::{asm, x86_64::_rdtsc}, panic::PanicInfo};
#[panic_handler]
fn panic(_: &PanicInfo) -> ! { loop {} }
const LINES: u64 = 1_000_000;
const LINE: &[u8] = b"a short line of output\n";
/// Buckets of 32 cycles, and then the sums of what is longer.
static mut FINE: [u32; 4096] = [0; 4096];
const EDGES: [u64; 9] = [1000, 2000, 4000, 8000, 16000, 64000, 256000, 1024000, u64::MAX];
fn call(n: u64, a: u64, b: u64, c: u64) -> i64 {
    let r;
    unsafe { asm!("syscall", inlateout("rax") n => r, in("rdi") a, in("rsi") b, in("rdx") c, lateout("rcx") _, lateout("r11") _) }
    r
}
fn text(s: &[u8]) { call(1, 2, s.as_ptr() as u64, s.len() as u64); }
fn number(mut n: u64) {
    let mut t = [b' '; 21]; let mut at = 20;
    loop { at -= 1; t[at] = b'0' + (n % 10) as u8; n /= 10; if n == 0 { break } }
    text(&t[at..])
}
#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let (mut counts, mut sums) = ([0u64; 9], [0u64; 9]);
    let begin = unsafe { _rdtsc() };
    let mut before = begin;
    for _ in 0..LINES {
        if call(1, 1, LINE.as_ptr() as u64, LINE.len() as u64) != LINE.len() as i64 { call(231, 1, 0, 0); }
        let now = unsafe { _rdtsc() };
        let took = now - before; before = now;
        let mut k = 0; while took >= EDGES[k] { k += 1 }
        counts[k] += 1; sums[k] += took;
        let f = (took / 32).min(4095) as usize;
        unsafe { let p = (&raw mut FINE).cast::<u32>().add(f); p.write(p.read() + 1) }
    }
    let all = before - begin;
    let mut seen = 0u64;
    let marks = [LINES / 10, LINES / 2, LINES * 9 / 10];
    let mut m = 0;
    text(b"p10,p50,p90 ");
    for f in 0..4096 {
        seen += unsafe { (&raw const FINE).cast::<u32>().add(f).read() } as u64;
        while m < 3 && seen >= marks[m] { number(f as u64 * 32 + 16); m += 1 }
    }
    text(b"cycles; mean "); number(all / LINES);
    text(b"\n");
    for k in 0..9 { text(b"  below "); if k == 8 { text(b"more ") } else { number(EDGES[k]) } text(b": writes "); number(counts[k]); text(b"percent of time "); number(sums[k] * 100 / all); text(b"\n"); }
    call(231, 0, 0, 0);
    loop {}
}
