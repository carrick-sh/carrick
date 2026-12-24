//! What the CPUs of a machine share: its memory, and what each must hear of the others.
//!
//! The CPUs run at the same moment. Translated code reaches RAM by itself, and the host's own CPU keeps the promises
//! about order and atomicity, because the guest's instructions run as they are. What is left for this file:
//!
//! | A CPU runs | and then |
//! |---|---|
//! | `TLBI` for every CPU | it stops the others before its next instruction. They come back without any old translation |
//! | `IC` | the page gets a new version. Whoever runs an `ISB` after it finds that its blocks are old |
//! | The host writes to a page with code | the page gets a new version. A CPU finds it when it next leaves its blocks |
//! | a load-exclusive that can't be copied | it stops the others until the store-exclusive, or for a while |
//!
//! Beside RAM, a guest's physical addresses lead to the images, which nobody writes, and to the interrupt controller.
//! Only Rust goes to the controller. Code runs from an image as it does from RAM.
//!
//! `TLBI` is only complete at the `DSB` after it, and `IC` changes nothing for a CPU that hasn't run an `ISB`. So both
//! are early here, never late.
use crate::AtomicRmwOp;
use crate::handler::{
    AtomicOrdering, AtomicWidth, CodeGeneration, ExclusiveRefusal, ExclusiveShape, ExclusiveValue,
    Flush, GuestMemory, MemoryFault, Recorded, RunMemory, apply_atomic_rmw,
};
use crate::interrupts::Interrupts;
use crate::state::VirtualAddress;
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use carrick_machine::{CpuCount, GuestRam, Images};
use carrick_soft::budget::{CpuBudget, TranslationBudget};
use carrick_soft::everyone::{Alone, Everyone};
use carrick_soft::{Checked, FrameGpa, GuestVa, InlineRamPage, LeafAccess, PAGE_SIZE_4K};
use carrick_wire::{Gpa, wrong};
use core::num::{NonZeroU64, NonZeroUsize};
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicU8, AtomicU16, AtomicU32, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
    fence,
};

/// Whose memory a translation is of. No two machines in a process ever have the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachineId(NonZeroU64);
impl MachineId {
    #[expect(clippy::new_without_default, reason = "each is another one")]
    pub fn new() -> MachineId {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Relaxed);
        MachineId(NonZeroU64::new(id).expect("nobody makes 2^64 machines"))
    }
}

/// A page's version is the sum of its own count and the count for all pages. Both only go up, so an old sum never
/// comes back.
struct Versions {
    all: AtomicU64,
    /// 0 for a page that nobody has made a block from.
    pages: Box<[AtomicU64]>,
    /// Where the first page is.
    base: u64,
    /// Goes up with any version.
    epoch: AtomicU64,
}
impl Versions {
    /// The number of a page in RAM.
    fn page(&self, at: u64) -> Option<usize> {
        let page = at.checked_sub(self.base)? / PAGE_SIZE_4K;
        usize::try_from(page)
            .ok()
            .filter(|&page| page < self.pages.len())
    }
    /// Its version, if somebody has made a block from it.
    fn known(&self, page: usize) -> Option<u64> {
        let own = self.pages.get(page)?.load(Acquire);
        (own != 0).then(|| own.checked_add(self.all.load(Acquire)))?
    }
    /// For whoever makes a block from the page.
    fn of(&self, page: usize) -> Option<u64> {
        let own = self.pages.get(page)?;
        // `Acquire`: whoever sees a version sees the code that it is for.
        let own = match own.compare_exchange(0, 1, SeqCst, Acquire) {
            Ok(_) => 1,
            Err(own) => own,
        };
        // Beside the fence in `host_wrote`: either the host finds this version, or we see the host's code.
        fence(SeqCst);
        own.checked_add(self.all.load(Acquire))
    }
    fn next(&self, count: &AtomicU64) {
        count.fetch_add(1, AcqRel);
        self.epoch.fetch_add(1, AcqRel);
    }
    /// The host has written there. Most of what it writes is data, so only a page with code gets a new version.
    fn host_wrote(&self, at: Gpa, len: u64) {
        fence(SeqCst);
        let Some(last) = len.checked_sub(1).and_then(|len| at.0.checked_add(len)) else {
            return;
        };
        let (Some(first), Some(last)) = (self.page(at.0), self.page(last)) else {
            return;
        };
        for page in &self.pages[first..=last] {
            if page.load(SeqCst) != 0 && !wrong!(HostWritesTellNobody) {
                self.next(page);
            }
        }
    }
}

/// See the top of this file.
pub struct Shared {
    id: MachineId,
    ram: Arc<GuestRam>,
    images: Images,
    pub interrupts: Interrupts,
    everyone: Everyone,
    flushes: Flushes,
    versions: Arc<Versions>,
    cpus: NonZeroUsize,
    budget: CpuBudget,
}

/// How many flushes there were, and which the last ones were. A CPU that comes in drops what they name. Whoever adds one
/// is alone, so nobody reads meanwhile.
struct Flushes {
    /// From 1.
    count: AtomicU64,
    last: [[AtomicU64; 2]; KEPT_FLUSHES],
}
/// A CPU that has missed more drops everything.
const KEPT_FLUSHES: usize = 64;
impl Default for Flushes {
    fn default() -> Self {
        Flushes {
            count: AtomicU64::new(1),
            last: [const { [const { AtomicU64::new(0) }; 2] }; KEPT_FLUSHES],
        }
    }
}
impl Flushes {
    const ALL: u64 = 0;
    const SPACE: u64 = 1;
    const PAGE: u64 = 2;
    const PAGE_EVERYWHERE: u64 = 3;
    fn add(&self, flush: Flush) {
        let (what, va) = match flush {
            Flush::All => (Self::ALL, 0),
            Flush::Space(asid) => (Self::SPACE | u64::from(asid) << 8, 0),
            Flush::Page { va, asid: None } => (Self::PAGE_EVERYWHERE, va.raw()),
            Flush::Page {
                va,
                asid: Some(asid),
            } => (Self::PAGE | u64::from(asid) << 8, va.raw()),
        };
        let count = self.count.load(Relaxed);
        let place = &self.last[count as usize % KEPT_FLUSHES];
        place[0].store(what, Relaxed);
        place[1].store(va, Relaxed);
        self.count.store(count + 1, Release);
    }
    fn since(&self, seen: u64) -> Option<Vec<Flush>> {
        let now = self.count.load(Acquire);
        let missed = now.checked_sub(seen)?;
        if missed > KEPT_FLUSHES as u64 && !wrong!(OldFlushesAreForgotten) {
            return None;
        }
        let first = seen.max(now.saturating_sub(KEPT_FLUSHES as u64));
        let flush = |count: u64| {
            let [what, va] = self.last[count as usize % KEPT_FLUSHES]
                .each_ref()
                .map(|word| word.load(Relaxed));
            let (va, asid) = (GuestVa::new(va), (what >> 8) as u16);
            match what & 0xff {
                Self::SPACE => Flush::Space(asid),
                Self::PAGE => Flush::Page {
                    va,
                    asid: Some(asid),
                },
                Self::PAGE_EVERYWHERE => Flush::Page { va, asid: None },
                _ => Flush::All,
            }
        };
        Some((first..now).map(flush).collect())
    }
}

impl Shared {
    /// For a machine with so many CPUs, which share `budget` evenly. `None` if one of them couldn't run with its share.
    pub fn new(
        ram: Arc<GuestRam>,
        images: Images,
        cpus: CpuCount,
        budget: TranslationBudget,
    ) -> Option<Shared> {
        let interrupts = Interrupts::new(cpus.get());
        let cpus = NonZeroUsize::new(cpus.get() as usize)?;
        let pages = ram.len() / PAGE_SIZE_4K;
        let budget = budget.share(cpus)?;
        let versions = Arc::new(Versions {
            all: AtomicU64::new(1),
            pages: (0..pages).map(|_| AtomicU64::new(0)).collect(),
            base: ram.base().0,
            epoch: AtomicU64::new(1),
        });
        let changed = versions.clone();
        ram.listen(move |at, len| changed.host_wrote(at, len));
        Some(Shared {
            budget,
            cpus,
            id: MachineId::new(),
            ram,
            images,
            interrupts,
            everyone: Everyone::default(),
            flushes: Flushes::default(),
            versions,
        })
    }
    /// What each CPU may take for translated code.
    pub fn budget(&self) -> CpuBudget {
        self.budget
    }
    pub fn ram(&self) -> &Arc<GuestRam> {
        &self.ram
    }
    pub fn images(&self) -> &Images {
        &self.images
    }

    /// A load from a place that isn't RAM.
    fn read_elsewhere(&self, at: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        if let Some(image) = self.images.bytes(Gpa(at.0), bytes.len() as u64) {
            bytes.copy_from_slice(image);
            return Ok(());
        }
        let value = self.interrupts.read(at.0, bytes.len());
        let value = value.ok_or(MemoryFault {
            access: LeafAccess::Read,
            address: at,
        })?;
        // It knows only registers of 4 and 8 bytes.
        bytes.copy_from_slice(&value.to_le_bytes()[..bytes.len()]);
        Ok(())
    }
    fn write_elsewhere(&self, at: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        let mut value = [0; 8];
        let done = match value.get_mut(..bytes.len()) {
            Some(part) => {
                part.copy_from_slice(bytes);
                let value = u64::from_le_bytes(value);
                self.interrupts.write(at.0, bytes.len(), value)
            }
            None => None,
        };
        done.ok_or(MemoryFault {
            access: LeafAccess::Write,
            address: at,
        })
    }
}

/// One CPU's way to the memory. It is the only one that a CPU has.
pub struct Memory<'m> {
    shared: &'m Shared,
    cpu: usize,
    /// Between [`Self::come_in`] and [`Self::go_out`].
    inside: bool,
    /// It has run this `TLBI`, and the others haven't heard of it.
    owes_flush: Option<Flush>,
    alone: Option<Alone>,
    /// What the last load-exclusive saw.
    saw: Option<ExclusiveValue>,
}

impl<'m> Memory<'m> {
    pub fn new(shared: &'m Shared, cpu: usize) -> Memory<'m> {
        assert!(
            cpu < shared.cpus.get().min(carrick_soft::everyone::MOST_CPUS),
            "this machine has no CPU {cpu}"
        );
        Memory {
            shared,
            cpu,
            inside: false,
            owes_flush: None,
            alone: None,
            saw: None,
        }
    }

    /// The CPU may use addresses that it looks up from now on.
    pub fn come_in(&mut self) {
        self.shared.everyone.come_in(self.cpu);
        self.inside = true;
    }
    pub fn go_out(&mut self) {
        self.shared.everyone.go_out(self.cpu);
        self.inside = false;
    }
    /// Tells the other CPUs what this one has changed. The CPU is out.
    pub fn pay(&mut self) {
        let Some(flush) = self.owes_flush.take().filter(|_| !wrong!(FlushTellsNobody)) else {
            return;
        };
        let was_alone = self.alone.is_some();
        if !wrong!(FlushWaitsForNobody) {
            self.stop_others();
        }
        self.shared.flushes.add(flush);
        if !was_alone {
            self.let_others_go();
        }
    }
    /// Until [`Self::let_others_go`], nobody else runs. The CPU is out.
    pub fn stop_others(&mut self) {
        if self.alone.is_none() {
            self.alone = Some(self.shared.everyone.stop(self.cpu));
        }
    }
    pub fn let_others_go(&mut self) {
        if let Some(alone) = self.alone.take() {
            self.shared.everyone.go(alone);
        }
    }

    /// Whether a load-exclusive may run in Rust now.
    fn may_hold_a_window(&self) -> bool {
        if wrong!(ExclusivesCompareValues) {
            return true;
        }
        self.alone.is_some() || wrong!(WindowStopsNobody)
    }

    /// The parts of an access that each lie in one page. `None` if it isn't in RAM.
    fn places(&self, at: VirtualAddress, len: usize) -> Option<impl Iterator<Item = Checked<'m>>> {
        let bytes = self.shared.ram.bytes(Gpa(at.0), len as u64).ok()?;
        let page = PAGE_SIZE_4K as usize;
        let first = page - at.0 as usize % page;
        let mut done = 0;
        Some(core::iter::from_fn(move || {
            let left = len - done;
            let n = left.min(if done == 0 { first } else { page });
            let part = (n != 0).then(|| bytes.part(done, n)).flatten()?;
            done += n;
            // SAFETY: `part` is so many bytes of RAM, which stays the guest's as long as `shared` borrows it.
            Some(unsafe { Checked::of_the_host(part.as_ptr().as_ptr(), n) })
        }))
    }
}

/// If the engine panics in the middle of a block, the others go on until somebody tells them. Without this they would wait for
/// this CPU, and hear no kick.
impl Drop for Memory<'_> {
    fn drop(&mut self) {
        if wrong!(PanicStaysInside) {
            return;
        }
        if self.inside {
            self.go_out();
        }
        self.let_others_go();
    }
}

fn only_in_ram(at: VirtualAddress) -> MemoryFault {
    MemoryFault {
        access: LeafAccess::Write,
        address: at,
    }
}

/// Runs `$body` with `$cell`, the host's atomic of the access's own width, whose number is a `$t`. `$nowhere` says what
/// becomes of an access outside RAM.
macro_rules! with_cell {
    ($memory:expr, $at:expr, $width:expr, else $nowhere:expr, |$cell:ident: $t:ident| $body:expr) => {{
        let Ok(bytes) = $memory.shared.ram.bytes(Gpa($at.0), $width.bytes() as u64) else {
            return $nowhere;
        };
        // The handler has seen to it that the address is a multiple of the width, so there is a view.
        let odd = only_in_ram($at);
        with_cell!(@each bytes, odd, $width, $cell, $t, $body, U8 AtomicU8 u8, U16 AtomicU16 u16, U32 AtomicU32 u32,
            U64 AtomicU64 u64)
    }};
    (@each $bytes:ident, $odd:ident, $width:expr, $cell:ident, $t:ident, $body:expr, $($name:ident $atomic:ident $number:ident),+) => {
        match $width {
            $(AtomicWidth::$name => {
                type $t = $number;
                let $cell: &$atomic = $bytes.view(0).ok_or($odd)?;
                $body
            })+
        }
    };
}

#[expect(
    clippy::useless_conversion,
    reason = "`with_cell!` writes its body for four widths, and one is `u64`"
)]
impl GuestMemory for Memory<'_> {
    fn read(&mut self, at: VirtualAddress, bytes: &mut [u8]) -> Result<(), MemoryFault> {
        let Some(places) = self.places(at, bytes.len()) else {
            return self.shared.read_elsewhere(at, bytes);
        };
        let mut rest = bytes;
        for place in places {
            let (now, later) = rest.split_at_mut(place.len());
            place.load(now);
            rest = later;
        }
        Ok(())
    }
    fn write(&mut self, at: VirtualAddress, bytes: &[u8]) -> Result<(), MemoryFault> {
        let Some(places) = self.places(at, bytes.len()) else {
            return self.shared.write_elsewhere(at, bytes);
        };
        let mut rest = bytes;
        for place in places {
            let (now, later) = rest.split_at(place.len());
            place.store(now);
            if wrong!(SlowStoreTwice) {
                carrick_soft::linger();
                place.store(now);
            }
            rest = later;
        }
        Ok(())
    }

    // The orders are never weaker than what the instruction asks for.
    fn atomic_load(
        &mut self,
        at: VirtualAddress,
        width: AtomicWidth,
        _: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        let elsewhere = || {
            let mut value = [0; 8];
            let bytes = &mut value[..width.bytes()];
            self.shared.read_elsewhere(at, bytes)?;
            Ok(u64::from_le_bytes(value))
        };
        with_cell!(self, at, width, else elsewhere(), |cell: T| Ok(
            <u64 as From<T>>::from(cell.load(SeqCst))
        ))
    }
    fn atomic_store(
        &mut self,
        at: VirtualAddress,
        width: AtomicWidth,
        value: u64,
        _: AtomicOrdering,
    ) -> Result<(), MemoryFault> {
        let elsewhere = || {
            let bytes = &value.to_le_bytes()[..width.bytes()];
            self.shared.write_elsewhere(at, bytes)
        };
        with_cell!(self, at, width, else elsewhere(), |cell: T| {
            cell.store(value as T, SeqCst);
            Ok(())
        })
    }
    fn atomic_compare_exchange_value(
        &mut self,
        at: VirtualAddress,
        width: AtomicWidth,
        expected: u64,
        desired: u64,
        _: AtomicOrdering,
        _: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        with_cell!(self, at, width, else Err(only_in_ram(at)), |cell: T| {
            let (Ok(old) | Err(old)) =
                cell.compare_exchange(expected as T, desired as T, SeqCst, SeqCst);
            Ok(<u64 as From<T>>::from(old))
        })
    }
    fn atomic_rmw(
        &mut self,
        at: VirtualAddress,
        width: AtomicWidth,
        op: AtomicRmwOp,
        operand: u64,
        _: AtomicOrdering,
    ) -> Result<u64, MemoryFault> {
        with_cell!(self, at, width, else Err(only_in_ram(at)), |cell: T| {
            let next =
                |old| Some(apply_atomic_rmw(width, op, <u64 as From<T>>::from(old), operand) as T);
            let (Ok(old) | Err(old)) = cell.fetch_update(SeqCst, SeqCst, next);
            Ok(<u64 as From<T>>::from(old))
        })
    }

    fn exclusive_load(
        &mut self,
        at: VirtualAddress,
        shape: ExclusiveShape,
        order: AtomicOrdering,
    ) -> Result<ExclusiveValue, ExclusiveRefusal> {
        if !self.may_hold_a_window() {
            return Err(ExclusiveRefusal::NotAlone);
        }
        let mut half = |skip: u64, width| {
            self.atomic_load(VirtualAddress(at.0.wrapping_add(skip)), width, order)
        };
        let value = match shape {
            ExclusiveShape::Scalar(width) => ExclusiveValue::Scalar(half(0, width)?),
            ExclusiveShape::PairU64 => ExclusiveValue::PairU64(
                half(0, AtomicWidth::U32)? as u32,
                half(4, AtomicWidth::U32)? as u32,
            ),
            ExclusiveShape::PairU128 => {
                ExclusiveValue::PairU128(half(0, AtomicWidth::U64)?, half(8, AtomicWidth::U64)?)
            }
        };
        self.saw = Some(value);
        Ok(value)
    }
    fn exclusive_store(
        &mut self,
        at: VirtualAddress,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        order: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        // The others run again, so somebody may have stored there. The guest has to try once more.
        if !self.may_hold_a_window() {
            return Ok(false);
        }
        let mut half = |skip: u64, width, value| {
            self.atomic_store(VirtualAddress(at.0.wrapping_add(skip)), width, value, order)
        };
        match (shape, value) {
            (ExclusiveShape::Scalar(width), ExclusiveValue::Scalar(value))
                if wrong!(WindowStopsNobody) =>
            {
                half(0, width, value)?
            }
            (ExclusiveShape::Scalar(width), ExclusiveValue::Scalar(value)) => {
                // The host's threads run on, and may have stored there. They never store a pair.
                let Some(ExclusiveValue::Scalar(saw)) = self.saw else {
                    return Ok(false);
                };
                let found = self.atomic_compare_exchange_value(at, width, saw, value, order, order);
                return Ok(found? == saw);
            }
            (ExclusiveShape::PairU64, ExclusiveValue::PairU64(low, high)) => {
                half(0, AtomicWidth::U32, low.into())?;
                half(4, AtomicWidth::U32, high.into())?;
            }
            (ExclusiveShape::PairU128, ExclusiveValue::PairU128(low, high)) => {
                half(0, AtomicWidth::U64, low)?;
                half(8, AtomicWidth::U64, high)?;
            }
            _ => unreachable!("a value has the shape of its access"),
        }
        Ok(true)
    }

    fn code_cache_domain(&self) -> Option<MachineId> {
        Some(self.shared.id)
    }
    fn code_epoch(&self) -> u64 {
        self.shared.versions.epoch.load(Acquire)
    }
    fn code_epoch_place(&self) -> Option<&AtomicU64> {
        Some(&self.shared.versions.epoch)
    }
    fn tlb_generation(&self) -> u64 {
        self.shared.flushes.count.load(Acquire)
    }
    fn record_tlbi(&mut self, flush: Flush) -> Recorded {
        self.owes_flush = Some(flush);
        Recorded::WhenOut
    }
    fn flushes_since(&self, seen: u64) -> Option<Vec<Flush>> {
        self.shared.flushes.since(seen)
    }
    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        let versions = &self.shared.versions;
        match versions.page(frame.raw()) {
            Some(page) => versions.of(page).map(CodeGeneration),
            // An image has no page that ever changes.
            None => {
                let image = self.shared.images.bytes(Gpa(frame.raw()), PAGE_SIZE_4K);
                image.map(|_| CodeGeneration(versions.all.load(Acquire)))
            }
        }
    }
    fn known_code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        let versions = &self.shared.versions;
        let Some(page) = versions.page(frame.raw()) else {
            return self.code_generation(frame);
        };
        versions.known(page).map(CodeGeneration)
    }
    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        let versions = &self.shared.versions;
        match versions.page(frame.raw()) {
            Some(_) if wrong!(CodeChangeTellsNobody) => {}
            Some(page) => versions.next(&versions.pages[page]),
            // Outside RAM there is no code, and so nothing old. But the CPU counts each `IC` as one step.
            None => {
                versions.epoch.fetch_add(1, AcqRel);
            }
        }
        Ok(true)
    }
    fn invalidate_all_code(&mut self) {
        self.shared.versions.next(&self.shared.versions.all);
    }
    fn stage1_is_local(&self) -> bool {
        true
    }
}

impl<'m> RunMemory<'m> for Memory<'m> {
    fn inline_ram_page(&self, frame: FrameGpa, writable: bool) -> Option<InlineRamPage<'m>> {
        let (at, len) = (Gpa(frame.raw()), PAGE_SIZE_4K);
        let Ok(page) = self.shared.ram.bytes(at, len) else {
            let image = self.shared.images.bytes(at, len);
            let image = image.filter(|_| !writable || wrong!(CodeWritesIntoImages))?;
            // SAFETY: a page of an image, which stays there for as long as `'m`. Nobody writes it.
            return Some(unsafe {
                InlineRamPage::from_pinned_read_only(NonNull::from(image).cast())
            });
        };
        let page = page.as_ptr();
        // SAFETY: a page of RAM, which stays there for as long as `'m`. Other CPUs write it at the same moment, but only
        // translated code uses this address, with the guest's own instructions.
        Some(unsafe {
            if writable {
                InlineRamPage::from_pinned_read_write(page.cast())
            } else {
                InlineRamPage::from_pinned_read_only(page.cast())
            }
        })
    }
    fn must_go_out(&self) -> bool {
        self.owes_flush.is_some() || self.shared.everyone.somebody_else_is_alone(self.cpu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_machine::ImageFile;
    use std::{
        fs::File,
        panic::{AssertUnwindSafe, catch_unwind},
        sync::mpsc::channel,
        thread,
        time::Duration,
    };

    fn shared(images: Images, cpus: u32) -> Arc<Shared> {
        let ram = Arc::new(GuestRam::new(Gpa(0x4000_0000), 2 << 20).unwrap());
        let cpus = CpuCount::new(cpus).unwrap();
        let shared = Shared::new(ram, images, cpus, TranslationBudget::DEFAULT);
        Arc::new(shared.unwrap())
    }
    /// All programs of an image have the same pages. Translated code reads there by itself, and nothing gives it a page
    /// to write to. Whatever goes the long way is refused too.
    #[test]
    fn nobody_writes_into_an_image() {
        let name = format!("carrick-soft-arm64-{}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let mut open = File::options();
        let file = open.read(true).write(true).create_new(true).open(&path);
        let file = file.unwrap();
        file.set_len(2 << 20).unwrap();
        std::fs::remove_file(path).unwrap();
        let images = Images::after(2 << 20, 1 << 40).unwrap();
        let image = ImageFile::open(&file).unwrap();
        let at = images.add(image, |_, _, _| Ok(())).unwrap();
        let shared = shared(images, 1);
        let mut memory = Memory::new(&shared, 0);
        for page in [0, 511] {
            let at = at.0 + page * PAGE_SIZE_4K;
            let frame = FrameGpa::new(at);
            assert!(
                memory.inline_ram_page(frame, false).is_some(),
                "page {page}"
            );
            let writes = memory.inline_ram_page(frame, true);
            assert!(
                writes.is_none(),
                "code may write to page {page} of an image"
            );
            let at = VirtualAddress(at);
            memory.read(at, &mut [0; 8]).unwrap();
            let refused = memory.write(at, &[1; 8]).unwrap_err();
            assert_eq!((refused.access, refused.address), (LeafAccess::Write, at));
        }
    }

    /// One CPU panics while it is in, or while it is alone. Another one must still be able to stop everybody, and to come in.
    #[test]
    fn whoever_gives_up_holds_up_nobody() {
        for alone in [false, true] {
            let shared = shared(Images::after(0, 1 << 40).unwrap(), 2);
            let end = catch_unwind(AssertUnwindSafe(|| {
                let mut memory = Memory::new(&shared, 0);
                if alone {
                    memory.stop_others();
                } else {
                    memory.come_in();
                }
                panic!("the engine gives up")
            }));
            assert!(end.is_err());
            let (tell, news) = channel();
            thread::spawn(move || {
                let mut memory = Memory::new(&shared, 1);
                memory.stop_others();
                memory.let_others_go();
                memory.come_in();
                memory.go_out();
                tell.send(()).unwrap();
            });
            let through = news.recv_timeout(Duration::from_secs(10));
            assert_eq!(through, Ok(()), "it still waits for a CPU that is gone");
        }
    }
}
