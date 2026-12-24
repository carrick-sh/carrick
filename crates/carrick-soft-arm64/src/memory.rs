//! What the CPUs of a machine share: its memory, and what each must hear of the others.
//!
//! The CPUs run at the same moment. Translated code reaches RAM by itself, and the host's own CPU keeps the promises
//! about order and atomicity, because the guest's instructions run as they are. What is left for this file:
//!
//! | A CPU runs | and then |
//! |---|---|
//! | `TLBI` for every CPU | it stops the others before its next instruction. They come back without any old translation |
//! | `IC` | the page gets a new version. Whoever runs an `ISB` after it finds that its blocks are old |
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
    GuestMemory, MemoryFault, RunMemory, apply_atomic_rmw,
};
use crate::interrupts::Interrupts;
use crate::state::VirtualAddress;
use alloc::{boxed::Box, sync::Arc};
use carrick_machine::{GuestRam, Images};
use carrick_soft::everyone::{Alone, Everyone};
use carrick_soft::{Checked, FrameGpa, InlineRamPage, LeafAccess, PAGE_SIZE_4K};
use carrick_wire::{Gpa, wrong};
use core::num::NonZeroU64;
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicU8, AtomicU16, AtomicU32, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, SeqCst},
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
    pages: Box<[AtomicU64]>,
    /// Goes up with any version.
    epoch: AtomicU64,
}
impl Versions {
    fn of(&self, page: usize) -> Option<u64> {
        // `Acquire`: whoever sees a version sees the code that it is for.
        let own = self.pages.get(page)?.load(Acquire);
        own.checked_add(self.all.load(Acquire))
    }
    fn next(&self, count: &AtomicU64) {
        count.fetch_add(1, AcqRel);
        self.epoch.fetch_add(1, AcqRel);
    }
}

/// See the top of this file.
pub struct Shared {
    id: MachineId,
    ram: Arc<GuestRam>,
    images: Images,
    pub interrupts: Interrupts,
    everyone: Everyone,
    /// How many `TLBI` there were, from 1.
    flushes: AtomicU64,
    versions: Versions,
}

impl Shared {
    pub fn new(ram: Arc<GuestRam>, images: Images, cpus: u32) -> Shared {
        let pages = ram.len() / PAGE_SIZE_4K;
        Shared {
            id: MachineId::new(),
            ram,
            images,
            interrupts: Interrupts::new(cpus),
            everyone: Everyone::default(),
            flushes: AtomicU64::new(1),
            versions: Versions {
                all: AtomicU64::new(1),
                pages: (0..pages).map(|_| AtomicU64::new(0)).collect(),
                epoch: AtomicU64::new(1),
            },
        }
    }
    /// The number of a page in RAM.
    fn page(&self, at: u64) -> Option<usize> {
        let page = at.checked_sub(self.ram.base().0)? / PAGE_SIZE_4K;
        usize::try_from(page)
            .ok()
            .filter(|&page| page < self.versions.pages.len())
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
    /// It has run a `TLBI` that the others haven't heard of.
    owes_flush: bool,
    alone: Option<Alone>,
    /// What the last load-exclusive saw. Only a planted mistake looks at it.
    #[cfg(carrick_planted)]
    saw: Option<ExclusiveValue>,
}

impl<'m> Memory<'m> {
    pub fn new(shared: &'m Shared, cpu: usize) -> Memory<'m> {
        assert!(
            cpu < carrick_soft::everyone::MOST_CPUS,
            "no machine has a CPU {cpu}"
        );
        Memory {
            shared,
            cpu,
            owes_flush: false,
            alone: None,
            #[cfg(carrick_planted)]
            saw: None,
        }
    }

    /// The CPU may use addresses that it looks up from now on.
    pub fn come_in(&self) {
        self.shared.everyone.come_in(self.cpu);
    }
    pub fn go_out(&self) {
        self.shared.everyone.go_out(self.cpu);
    }
    /// Tells the other CPUs what this one has changed. The CPU is out.
    pub fn pay(&mut self) {
        if !core::mem::take(&mut self.owes_flush) || wrong!(FlushTellsNobody) {
            return;
        }
        let was_alone = self.alone.is_some();
        if !wrong!(FlushWaitsForNobody) {
            self.stop_others();
        }
        self.shared.flushes.fetch_add(1, AcqRel);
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
        #[cfg(carrick_planted)]
        {
            self.saw = Some(value);
        }
        Ok(value)
    }
    fn exclusive_store(
        &mut self,
        at: VirtualAddress,
        shape: ExclusiveShape,
        value: ExclusiveValue,
        order: AtomicOrdering,
    ) -> Result<bool, MemoryFault> {
        #[cfg(carrick_planted)]
        if wrong!(ExclusivesCompareValues)
            && let (
                ExclusiveShape::Scalar(width),
                Some(ExclusiveValue::Scalar(saw)),
                ExclusiveValue::Scalar(new),
            ) = (shape, self.saw, value)
        {
            return Ok(
                self.atomic_compare_exchange_value(at, width, saw, new, order, order)? == saw,
            );
        }
        // The others run again, so somebody may have stored there. The guest has to try once more.
        if self.alone.is_none() && !wrong!(WindowStopsNobody) {
            return Ok(false);
        }
        let mut half = |skip: u64, width, value| {
            self.atomic_store(VirtualAddress(at.0.wrapping_add(skip)), width, value, order)
        };
        match (shape, value) {
            (ExclusiveShape::Scalar(width), ExclusiveValue::Scalar(value)) => {
                half(0, width, value)?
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
    fn tlb_generation(&self) -> u64 {
        self.shared.flushes.load(Acquire)
    }
    fn record_tlbi(&mut self) {
        self.owes_flush = true;
    }
    fn code_generation(&self, frame: FrameGpa) -> Option<CodeGeneration> {
        let versions = &self.shared.versions;
        match self.shared.page(frame.raw()) {
            Some(page) => versions.of(page).map(CodeGeneration),
            // An image has no page that ever changes.
            None => {
                let image = self.shared.images.bytes(Gpa(frame.raw()), PAGE_SIZE_4K);
                image.map(|_| CodeGeneration(versions.all.load(Acquire)))
            }
        }
    }
    fn invalidate_code_frame(&mut self, frame: FrameGpa) -> Result<bool, MemoryFault> {
        let versions = &self.shared.versions;
        match self.shared.page(frame.raw()) {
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
            let image = self.shared.images.bytes(at, len).filter(|_| !writable)?;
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
        self.owes_flush || self.shared.everyone.somebody_else_is_alone(self.cpu)
    }
}
