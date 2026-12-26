//! Only for tracing, and never landed: how often each place takes the kernel's lock, how long it waits, and how long it holds it.
#![allow(clippy::all, clippy::pedantic, clippy::restriction, missing_docs)]
use core::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};

pub const PLACES: usize = 128;
pub const STACKS: usize = 16;
#[repr(C, align(4096))]
pub struct Table {
    pub magic: [AtomicU64; 4],
    /// Where the name is, so long, and 158 words of its text.
    pub names: [[AtomicU64; 160]; PLACES],
    /// Holds, ticks waited, ticks held, holds that waited for more than 200 ticks.
    pub counts: [[[AtomicU64; 4]; PLACES]; STACKS],
}
pub const MAGIC: [u64; 3] = [
    0x6b63_6f6c_2065_6874,
    0x7365_6361_6c70_2073,
    0x0121_0121_0121_0121,
];
pub static TABLE: Table = Table {
    magic: [const { AtomicU64::new(0) }; 4],
    names: [const { [const { AtomicU64::new(0) }; 160] }; PLACES],
    counts: [const { [const { [const { AtomicU64::new(0) }; 4] }; PLACES] }; STACKS],
};
#[inline(always)]
pub fn name_of<F>(_: &F) -> &'static str {
    core::any::type_name::<F>()
}
#[inline(always)]
pub fn now() -> u64 {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let now: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) now, options(nomem, nostack));
        now
    }
}
#[inline(never)]
pub fn notes(name: &'static str, waited: u64, held: u64) {
    let here = 0u8;
    let stack = (&raw const here as usize >> 14) % STACKS;
    let at = name.as_ptr() as u64;
    let mut place = (at as usize >> 3) % PLACES;
    for _ in 0..PLACES {
        let line = &TABLE.names[place];
        let has = line[0].load(Acquire);
        if has == at {
            break;
        }
        if has == 0 && line[0].compare_exchange(0, at, Relaxed, Relaxed).is_ok() {
            for (word, piece) in line[2..].iter().zip(name.as_bytes().chunks(8)) {
                let mut all = [0u8; 8];
                all[..piece.len()].copy_from_slice(piece);
                word.store(u64::from_le_bytes(all), Relaxed)
            }
            line[1].store(name.len() as u64, Release);
            for (word, magic) in TABLE.magic.iter().zip(MAGIC) {
                word.store(magic, Relaxed)
            }
            break;
        }
        if line[0].load(Acquire) == at {
            break;
        }
        place = (place + 1) % PLACES;
    }
    let to = &TABLE.counts[stack][place];
    for (word, more) in to.iter().zip([1, waited, held, u64::from(waited > 200)]) {
        word.fetch_add(more, Relaxed);
    }
}
