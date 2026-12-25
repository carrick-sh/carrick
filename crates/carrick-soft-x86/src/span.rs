//! An instruction's operand, after the engine has looked it up.
//!
//! An operand lies on one page or two, never on three, because none is longer than a page. All of it is looked up
//! before any of it is loaded or stored, so an instruction that faults there has stored nothing.
//!
//! A [`Span`] borrows the CPU. So nobody can stop the other CPUs, or wait for one, and then still use it: the wait
//! may have dropped the translations that it came from.
use crate::{
    context::SoftCpuContext,
    mmu::{SOFT_TLB_OFFSET_MASK, SOFT_TLB_PAGE_SIZE},
};
use carrick_soft::{AuthenticatedGpa, Checked, Way};
use carrick_wire::wrong;

/// What is behind an address of the guest.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Place {
    /// The guest's memory. If the frame holds code, a store must take its translations away first.
    Ram(*mut u8, Option<AuthenticatedGpa>),
    /// The CPU's own interrupt controller, and this offset in it.
    Apic(u16),
}

/// A [`Span`] without its CPU. The CPU keeps this while translated code works on a copy of the operand.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Pieces([Option<(Place, usize)>; 2]);

impl Pieces {
    fn code(self) -> [Option<AuthenticatedGpa>; 2] {
        self.0.map(|piece| match piece {
            Some((Place::Ram(_, code), _)) => code,
            Some((Place::Apic(_), _)) | None => None,
        })
    }
    /// How long the operand is. No instruction has one of more than a few hundred bytes.
    pub(crate) fn len(self) -> usize {
        self.0.iter().flatten().map(|(_, len)| len).sum()
    }
}

/// See the top of this file.
pub(crate) struct Span<'c> {
    ctx: &'c mut SoftCpuContext,
    pieces: Pieces,
}

impl<'c> Span<'c> {
    /// `look_up` finds one address, with the rights that the access needs. The CPU must be in, and it must stay in
    /// while `look_up` runs.
    ///
    /// # Panics
    /// If the operand is longer than a page.
    pub(crate) fn find<E>(
        ctx: &'c mut SoftCpuContext,
        va: u64,
        len: usize,
        mut look_up: impl FnMut(&mut SoftCpuContext, u64) -> Result<Place, E>,
    ) -> Result<Span<'c>, E> {
        assert!(len as u64 <= SOFT_TLB_PAGE_SIZE, "it needs a third page");
        let on_page = SOFT_TLB_PAGE_SIZE.strict_sub(va & SOFT_TLB_OFFSET_MASK);
        let first = len.min(on_page as usize);
        let mut pieces = Pieces::default();
        if first != 0 {
            pieces.0[0] = Some((look_up(ctx, va)?, first));
        }
        if first != len {
            let next = va.wrapping_add(first as u64);
            pieces.0[1] = Some((look_up(ctx, next)?, len.strict_sub(first)));
        }
        Ok(Span { ctx, pieces })
    }

    /// Lets go of the CPU, for translated code. [`Span::again`] takes it up.
    pub(crate) fn leave(self) -> Pieces {
        self.pieces
    }
    /// # Safety
    /// `ctx` has found `pieces` itself, and hasn't been out since.
    pub(crate) unsafe fn again(ctx: &'c mut SoftCpuContext, pieces: Pieces) -> Span<'c> {
        Span { ctx, pieces }
    }

    /// Is any of it in the interrupt controller?
    pub(crate) fn has_apic(&self) -> bool {
        (self.pieces.0.iter().flatten()).any(|(place, _)| matches!(place, Place::Apic(_)))
    }

    /// Loads each byte once.
    pub(crate) fn load(self, bytes: &mut [u8]) {
        assert_eq!(bytes.len(), self.pieces.len(), "a load of another length");
        let mut rest = bytes;
        for (place, len) in self.pieces.0.into_iter().flatten() {
            let (part, after) = rest.split_at_mut(len);
            rest = after;
            match place {
                Place::Ram(at, _) => checked(self.ctx, at, len).load(part),
                Place::Apic(offset) => {
                    let value = self.ctx.lapic_mmio_read(offset, len);
                    part.copy_from_slice(&value[..len]);
                }
            }
        }
    }

    /// Stores each byte once. If it is code, the old translations go first.
    pub(crate) fn store(self, bytes: &[u8]) {
        assert_eq!(bytes.len(), self.pieces.len(), "a store of another length");
        let Span { ctx, pieces } = self;
        changing(ctx, pieces.code(), |ctx| {
            let mut rest = bytes;
            for (place, len) in pieces.0.into_iter().flatten() {
                let (part, after) = rest.split_at(len);
                rest = after;
                match place {
                    Place::Ram(at, _) => checked(ctx, at, len).store(part),
                    Place::Apic(offset) => ctx.lapic_mmio_write(offset, part),
                }
            }
        });
    }

    /// Asks the host to do `CLFLUSH` for this byte.
    pub(crate) fn flush_line(self) {
        if let Some((Place::Ram(at, _), len)) = self.pieces.0[0] {
            checked(self.ctx, at, len).flush_line();
        }
    }
}

/// What a string instruction stores.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Source {
    /// `STOS`: the low bytes of this, again and again.
    Register(u64),
    /// `MOVS`: what is here.
    Memory(Place),
}
/// The elements of one `REP MOVS` or `REP STOS` that lie on one page, or on one page each. `ctx` has just found both.
/// It answers false if one of them is the interrupt controller. Then nothing was stored.
pub(crate) fn string(
    ctx: &mut SoftCpuContext,
    to: Place,
    from: Source,
    len: usize,
    width: usize,
    way: Way,
) -> bool {
    let Place::Ram(to, code) = to else {
        return false;
    };
    let from = match from {
        Source::Register(value) => Err(value),
        Source::Memory(Place::Ram(from, _)) => Ok(from),
        Source::Memory(Place::Apic(_)) => return false,
    };
    changing(ctx, [code, None], |ctx| {
        let to = checked(ctx, to, len);
        match from {
            Ok(from) => to.move_from(&checked(ctx, from, len), width, way),
            Err(value) => to.fill(value.to_le_bytes(), width, way),
        }
    });
    true
}

/// Stores into frames that may hold code. Another CPU may be waiting until that is done, or until `store` has panicked.
fn changing(
    ctx: &mut SoftCpuContext,
    code: [Option<AuthenticatedGpa>; 2],
    store: impl FnOnce(&mut SoftCpuContext),
) {
    if code.iter().any(Option::is_some) {
        let mark = ctx.seat.code().change(code);
        if wrong!(PanicLeavesTheMark) {
            store(ctx);
            return ctx.seat.changed(mark);
        }
        ctx.changing = Some(mark);
    }
    let marked = Marked(ctx);
    store(marked.0);
}
/// Takes the mark away again, whatever happens.
struct Marked<'c>(&'c mut SoftCpuContext);
impl Drop for Marked<'_> {
    fn drop(&mut self) {
        self.0.changed();
    }
}

/// The CPU has just looked `at` up, and hasn't been out since.
fn checked(ctx: &SoftCpuContext, at: *mut u8, len: usize) -> Checked<'_> {
    // SAFETY: only `Span` and `string` call this, with a place that `ctx` has found for just such an access. They
    // borrow the CPU, so it hasn't been out. `len` ends with the page.
    unsafe { Checked::new(&ctx.tlb, at, len) }
}
