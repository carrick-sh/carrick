//! The guest's memory, as the engine touches it. Three things write there, and all of them are here:
//!
//! - **An instruction that runs in Rust,** with [`Checked::store`] and its two sisters for strings.
//! - **Translated code,** through the address that [`Checked::for_translated_code`] gives it.
//! - **The page walker,** which sets the accessed and dirty bits with [`Word::swap`].
//!
//! Other CPUs read and write the same bytes at the same moment. So each byte is loaded or stored exactly once,
//! by an instruction that is written down here. C's `memcpy` doesn't promise that: it writes 5 bytes as two pieces
//! that overlap, and between the two another CPU can answer in the same place, and lose its answer.
//!
//! What the CPU promises to be one access is one here. What it doesn't goes in such pieces, from the front.
//!
//! - **x86-64** (Intel's Software Developer's Manual, volume 3A, "Guaranteed Atomic Operations"): 1, 2, 4 or 8 bytes,
//!   and 16 aligned ones, because our CPU shows AVX.
//! - **arm64** (Arm Architecture Reference Manual, "Single-copy atomicity"): 1, 2, 4 or 8 aligned bytes. If the host has
//!   FEAT_LSE2, also any of these lengths that lies inside 16 aligned bytes, and those 16 themselves. Without it nobody
//!   is promised more than 8, and the guest mustn't be told that it has it. An access that crosses such a border goes
//!   in the largest aligned pieces, so each half of a pair of registers is still whole.
//!
//! No place crosses a page, because the two may lie apart in the host. Whoever has an access that does makes two places,
//! and looks up both before the first byte moves: so a fault in the second page leaves the first one as it was.
use crate::{domains::HostVa, tlb::SoftTlb};
use carrick_wire::wrong;
use core::{
    arch::asm,
    marker::PhantomData,
    sync::atomic::{
        AtomicU64,
        Ordering::{AcqRel, Acquire},
    },
};

/// So many bytes inside one page, which this CPU has looked up with the rights that its access needs.
///
/// It borrows the CPU's translations. A CPU that stops the others may have to drop those first, and then this
/// address may be somebody else's. So that order doesn't compile:
/// ```compile_fail,E0502
/// # use carrick_soft::{Checked, SoftTlb, SoftVcpuSeat};
/// unsafe fn too_late(seat: &mut SoftVcpuSeat, tlb: &mut SoftTlb, at: *mut u8) {
///     // SAFETY: only an example.
///     unsafe {
///         let place = Checked::new(tlb, at, 8);
///         let mut alone = None;
///         seat.stop(tlb, &mut alone);
///         place.store(&[0; 8]);
///     }
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Checked<'t> {
    at: *mut u8,
    len: usize,
    of: PhantomData<&'t SoftTlb>,
}

/// Which way a string instruction goes.
#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Up,
    Down,
}

impl<'t> Checked<'t> {
    /// # Safety
    /// `at` is what `tlb`'s CPU has found for a page that it may use in the way that it will. All `len` bytes are in
    /// that page. The page stays the guest's until the CPU goes out, which takes `tlb`.
    pub unsafe fn new(tlb: &'t SoftTlb, at: *mut u8, len: usize) -> Checked<'t> {
        let _ = tlb;
        Checked {
            at,
            len,
            of: PhantomData,
        }
    }
    /// A place that no CPU has looked up, because it goes by the guest's physical address.
    ///
    /// # Safety
    /// All `len` bytes are in one page of the guest's, and stay the guest's as long as this value is used.
    pub unsafe fn of_the_host(at: *mut u8, len: usize) -> Checked<'static> {
        Checked {
            at,
            len,
            of: PhantomData,
        }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Stores each byte once.
    ///
    /// # Panics
    /// If it isn't as long as the place.
    pub fn store(&self, bytes: &[u8]) {
        assert_eq!(bytes.len(), self.len, "a store of another length");
        // SAFETY: `new` was promised the place, and `bytes` is ours.
        unsafe { pieces(bytes.as_ptr(), self.at, self.len, self.at, Now::Store) }
    }
    /// Loads each byte once.
    ///
    /// # Panics
    /// If it isn't as long as the place.
    pub fn load(&self, bytes: &mut [u8]) {
        assert_eq!(bytes.len(), self.len, "a load of another length");
        // SAFETY: as in `store`, the other way round.
        unsafe { pieces(self.at, bytes.as_mut_ptr(), self.len, self.at, Now::Load) }
    }

    #[cfg(target_arch = "x86_64")]
    /// `REP MOVS` with elements of `width` bytes, from place to place. If the two don't overlap, the host's own
    /// instruction does it. If they do, or if it goes down, one element comes after the other.
    ///
    /// # Panics
    /// If the places differ in length, or have no whole number of elements.
    pub fn move_from(&self, from: &Checked<'_>, width: usize, way: Way) {
        assert_eq!(from.len, self.len, "a move from another length");
        let apart = self.at.addr().abs_diff(from.at.addr()) >= self.len;
        if apart && way == Way::Up {
            assert!(self.len.is_multiple_of(width), "half an element");
            let mut count = self.len.strict_div(width);
            macro_rules! rep {
                ($insn:literal) => {
                    // SAFETY: `new` was promised both places. The direction flag is clear, as Rust wants it.
                    unsafe { asm!($insn, inout("rcx") count, inout("rsi") from.at => _, inout("rdi") self.at => _,
                        options(nostack, preserves_flags)) }
                };
            }
            match width {
                1 => rep!("rep movsb"),
                2 => rep!("rep movsw"),
                4 => rep!("rep movsd"),
                8 => rep!("rep movsq"),
                _ => unreachable!("no string instruction has such elements"),
            }
            debug_assert_eq!(count, 0);
            return;
        }
        self.each(width, way, |at, off| {
            let mut element = [0u8; 8];
            // SAFETY: `off` and `width` stay inside both places, and `each` has checked the width.
            unsafe {
                one(from.at.add(off), element.as_mut_ptr(), width);
                put(element.as_ptr(), at, width);
            }
        });
    }
    #[cfg(target_arch = "x86_64")]
    /// `REP STOS`: the first `width` bytes of `element`, again and again.
    ///
    /// # Panics
    /// If the place has no whole number of elements.
    pub fn fill(&self, element: [u8; 8], width: usize, way: Way) {
        // SAFETY: `each` stays inside the place, and has checked the width.
        self.each(width, way, |at, _| unsafe {
            put(element.as_ptr(), at, width)
        });
    }
    #[cfg(target_arch = "x86_64")]
    fn each(&self, width: usize, way: Way, mut f: impl FnMut(*mut u8, usize)) {
        assert!(
            matches!(width, 1 | 2 | 4 | 8),
            "no string instruction has such elements"
        );
        assert!(self.len.is_multiple_of(width), "half an element");
        let count = self.len.strict_div(width);
        for i in 0..count {
            let i = match way {
                Way::Up => i,
                Way::Down => count.strict_sub(i).strict_sub(1),
            };
            let off = width.strict_mul(i);
            // SAFETY: `off` is less than `len`.
            f(unsafe { self.at.add(off) }, off);
        }
    }

    #[cfg(target_arch = "x86_64")]
    /// Asks the host to write this place's cache line back and drop it, as `CLFLUSH` does.
    pub fn flush_line(&self) {
        // SAFETY: `new` was promised the place. The instruction changes nothing that anybody can see.
        unsafe { asm!("clflush [{}]", in(reg) self.at, options(nostack, preserves_flags)) }
    }

    /// The address, for the one instruction of translated code that waits for it.
    pub fn for_translated_code(self) -> *mut u8 {
        self.at
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Now {
    Store,
    Load,
}
/// Moves each byte once. `guest` is whichever of the two is the guest's.
///
/// # Safety
/// `from` can be read and `to` written, for `len` bytes. One of them is ours alone.
unsafe fn pieces(from: *const u8, to: *mut u8, len: usize, guest: *mut u8, now: Now) {
    let mut done = 0;
    while done < len {
        let left = len.strict_sub(done);
        let place = guest.addr().strict_add(done);
        let aligned = place.is_multiple_of(16);
        // SAFETY: `n` is never more than what is left.
        unsafe {
            let (from, to) = (from.add(done), to.add(done));
            let n = match left {
                16.. if aligned && wrong!(StoreInHalves) => {
                    one(from, to, 8);
                    // If a load waited as well, it would see the halves at the same distance, and find that they match.
                    if now == Now::Store {
                        crate::linger();
                    }
                    one(from.add(8), to.add(8), 8);
                    done = done.strict_add(16);
                    continue;
                }
                16.. if aligned => 16,
                8.. if whole(place, 8) => 8,
                4.. if whole(place, 4) => 4,
                2.. if whole(place, 2) => 2,
                _ => 1,
            };
            match now {
                Now::Store => put(from, to, n),
                Now::Load => one(from, to, n),
            }
            done = done.strict_add(n);
        }
    }
}
/// Can `n` bytes there be one access? On x86-64 one that crosses a cache line isn't promised to be, but nor is any
/// smaller piece of it.
#[cfg(target_arch = "x86_64")]
fn whole(_place: usize, _n: usize) -> bool {
    true
}
#[cfg(target_arch = "aarch64")]
fn whole(place: usize, n: usize) -> bool {
    let inside_16 = (place % 16).strict_add(n) <= 16;
    place.is_multiple_of(n) || (inside_16 && std::arch::is_aarch64_feature_detected!("lse2"))
}

/// One piece of a store.
///
/// # Safety
/// As [`one`].
unsafe fn put(from: *const u8, to: *mut u8, n: usize) {
    if wrong!(StoresTwice) {
        // SAFETY: the caller's promise.
        unsafe { one(from, to, n) }
        crate::linger();
    }
    // SAFETY: the caller's promise.
    unsafe { one(from, to, n) }
}
/// One load and one store of `n` bytes, which must be 1, 2, 4, 8 or 16. For 16, one of the two addresses is aligned,
/// and that access is whole.
///
/// # Safety
/// `from` can be read and `to` written, for `n` bytes.
#[cfg(target_arch = "x86_64")]
unsafe fn one(from: *const u8, to: *mut u8, n: usize) {
    macro_rules! through {
        ($register:ident, $load:literal, $store:literal) => {
            // SAFETY: the caller's promise. It uses no stack and no flag.
            unsafe {
                asm!($load, $store, from = in(reg) from, to = in(reg) to, t = out($register) _,
                    options(nostack, preserves_flags))
            }
        };
    }
    match n {
        1 => through!(reg_byte, "mov {t}, [{from}]", "mov [{to}], {t}"),
        2 => through!(reg, "mov {t:x}, [{from}]", "mov [{to}], {t:x}"),
        4 => through!(reg, "mov {t:e}, [{from}]", "mov [{to}], {t:e}"),
        8 => through!(reg, "mov {t:r}, [{from}]", "mov [{to}], {t:r}"),
        // On a CPU with AVX, which this host has to have, these do the same as the aligned ones if it is.
        16 => through!(xmm_reg, "movdqu {t}, [{from}]", "movdqu [{to}], {t}"),
        _ => unreachable!("no piece is that long"),
    }
}

/// As for x86-64. `LDP` and `STP` of 16 aligned bytes are one access each if the host has FEAT_LSE2, and two if not.
///
/// # Safety
/// As there.
#[cfg(target_arch = "aarch64")]
unsafe fn one(from: *const u8, to: *mut u8, n: usize) {
    macro_rules! through {
        ($load:literal, $store:literal) => {
            // SAFETY: the caller's promise. It uses no stack and no flag.
            unsafe {
                asm!($load, $store, from = in(reg) from, to = in(reg) to, t = out(reg) _, u = out(reg) _,
                    options(nostack, preserves_flags))
            }
        };
    }
    match n {
        1 => through!("ldrb {t:w}, [{from}]", "strb {t:w}, [{to}] // {u}"),
        2 => through!("ldrh {t:w}, [{from}]", "strh {t:w}, [{to}] // {u}"),
        4 => through!("ldr {t:w}, [{from}]", "str {t:w}, [{to}] // {u}"),
        8 => through!("ldr {t:x}, [{from}]", "str {t:x}, [{to}] // {u}"),
        16 => through!("ldp {t:x}, {u:x}, [{from}]", "stp {t:x}, {u:x}, [{to}]"),
        _ => unreachable!("no piece is that long"),
    }
}

/// An entry of the guest's page tables. Only the page walker has one, because the CPU itself reads and marks them.
#[derive(Clone, Copy, Debug)]
pub struct Word<'m>(&'m AtomicU64);
impl<'m> Word<'m> {
    /// # Safety
    /// `at` is aligned to 8 bytes, and in memory that is the guest's for as long as `'m`.
    pub unsafe fn new(at: HostVa) -> Word<'m> {
        // SAFETY: the caller's promise.
        Word(unsafe { &*(at.raw() as *const AtomicU64) })
    }
    pub fn load(&self) -> u64 {
        self.0.load(Acquire)
    }
    /// Puts `new` there if it still is `old`. Then the answer is true.
    pub fn swap(&self, old: u64, new: u64) -> bool {
        self.0.compare_exchange(old, new, AcqRel, Acquire).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(align(4096))]
    struct Page([u8; 4096]);

    /// Every length and every place, against a plain copy.
    #[test]
    fn each_byte_arrives_and_no_other() {
        let tlb = SoftTlb::new();
        let mut page = Page([0xee; 4096]);
        for len in 0..=70 {
            for at in 0..=17 {
                let bytes: Vec<u8> = (1..=len as u8).collect();
                let base = page.0.as_mut_ptr();
                // SAFETY: inside `page`, and nobody else has it.
                let place = unsafe { Checked::new(&tlb, base.add(at), len) };
                place.store(&bytes);
                let mut back = vec![0; len];
                place.load(&mut back);
                assert_eq!(back, bytes, "{len} bytes at {at}");
                assert_eq!(page.0[at..at + len], bytes);
                assert!(page.0[..at].iter().all(|&b| b == 0xee));
                assert!(page.0[at + len..].iter().all(|&b| b == 0xee));
                page.0.fill(0xee);
            }
        }
    }

    /// Against what the manual says that `REP MOVS` and `REP STOS` do, one element after the other.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn strings_go_as_the_manual_says() {
        let tlb = SoftTlb::new();
        for width in [1, 2, 4, 8] {
            for way in [Way::Up, Way::Down] {
                for from in [0usize, 8, 16, 24, 64] {
                    let (to, len) = (16usize, 32usize);
                    let mut want: Vec<u8> = (0..128).collect();
                    let mut order: Vec<usize> = (0..len).step_by(width).collect();
                    if way == Way::Down {
                        order.reverse();
                    }
                    for off in &order {
                        want.copy_within(from + off..from + off + width, to + off);
                    }
                    let mut page = Page([0; 4096]);
                    page.0.iter_mut().zip(0..128).for_each(|(b, n)| *b = n);
                    let base = page.0.as_mut_ptr();
                    // SAFETY: inside `page`, and nobody else has it.
                    let [from, to] =
                        [from, to].map(|at| unsafe { Checked::new(&tlb, base.add(at), len) });
                    to.move_from(&from, width, way);
                    assert_eq!(page.0[..128], want[..], "{width} bytes, {way:?}");
                    to.fill([1, 2, 3, 4, 5, 6, 7, 8], width, way);
                    let element = [1, 2, 3, 4, 5, 6, 7, 8];
                    assert!(page.0[16..48].chunks(width).all(|e| *e == element[..width]));
                }
            }
        }
    }

    /// One CPU stores all zeros and all ones in turn, another loads the same bytes. Where the CPU promises one access,
    /// no load may see some of each. They go on until each place has changed often enough between two loads.
    #[test]
    fn no_load_sees_part_of_a_store() {
        use core::sync::atomic::{AtomicBool, Ordering::Relaxed};
        struct Shared(*mut u8);
        // SAFETY: only `Checked` uses the address.
        unsafe impl Sync for Shared {}
        const CHANGES: u32 = 2_000;

        if std::thread::available_parallelism().is_ok_and(|n| n.get() < 2) {
            assert!(std::env::var_os("CI").is_none(), "it can't race on one CPU");
            eprintln!("NO RACE TRIED: no_load_sees_part_of_a_store needs 2 CPUs");
            return;
        }
        let mut page = Page([0; 4096]);
        let base = Shared(page.0.as_mut_ptr());
        let base = &base;
        for len in [1usize, 2, 4, 8, 16] {
            for at in (0..16).filter(|&at| {
                if len == 16 {
                    at == 0
                } else {
                    whole(at, len) && at + len <= 16
                }
            }) {
                if len == 16 && !sixteen_are_whole() {
                    continue;
                }
                let quit = AtomicBool::new(false);
                std::thread::scope(|s| {
                    s.spawn(|| {
                        let tlb = SoftTlb::new();
                        // SAFETY: inside the page, which outlives this scope. Both threads use only `Checked`.
                        let place = unsafe { Checked::new(&tlb, base.0.add(at), len) };
                        while !quit.load(Relaxed) {
                            place.store(&[0xff; 16][..len]);
                            place.store(&[0; 16][..len]);
                        }
                    });
                    let tlb = SoftTlb::new();
                    // SAFETY: as above.
                    let place = unsafe { Checked::new(&tlb, base.0.add(at), len) };
                    let start = std::time::Instant::now();
                    let (mut changes, mut last, mut torn) = (0, 0, None);
                    while changes < CHANGES && torn.is_none() {
                        let mut saw = [0; 16];
                        place.load(&mut saw[..len]);
                        if saw[..len].iter().any(|&b| b != saw[0]) {
                            torn = Some(saw);
                        }
                        changes += u32::from(saw[0] != last);
                        last = saw[0];
                        if start.elapsed().as_secs() > 60 {
                            break;
                        }
                    }
                    quit.store(true, Relaxed);
                    assert_eq!(torn, None, "it saw part of a store of {len} bytes at {at}");
                    assert!(
                        changes >= CHANGES,
                        "only {changes} changes seen, {len} bytes at {at}"
                    );
                });
            }
        }
    }
    fn sixteen_are_whole() -> bool {
        #[cfg(target_arch = "x86_64")]
        return std::arch::is_x86_feature_detected!("avx");
        #[cfg(target_arch = "aarch64")]
        return std::arch::is_aarch64_feature_detected!("lse2");
    }
}
