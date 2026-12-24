//! The x86-64 TLB flush ordering protocol, shared verbatim by `cpu::spaces` and
//! `tests/flush_model.rs`.
//!
//! Each CPU remembers translations until it is told otherwise, and only it can drop them. So
//! whoever changes a table interrupts every CPU that has the space, and waits for all of them.
//! Every request gets a number, and each CPU says how far it has got:
//!
//! ```text
//! asker:   unmap; n = ++ASKED; who has the space? (next before active); interrupt/park; wait
//! asked:   n = ASKED; reload CR3; seen = n
//! arrives: mask; next = space; n = ASKED; load CR3; seen = n; active = space; next = 0; unmask
//! ```
//!
//! - *A CPU arrives while the table changes.* Either the asker sees it in `next`, or it wrote
//!   `next` after the asker looked. Then it loads the table after the change, and has nothing old.
//! - *A CPU leaves meanwhile.* `active` names the old space until the CPU has dropped it.
//! - *The asker reads `next` before `active`.* The other way round, it could see `active` before
//!   the change and `next` after it, and miss the CPU in both.
//! - *The numbers are for all spaces together.* With one count for each, a CPU that comes from
//!   another space would show that one's larger number.
//! - *`arrive` masks interrupts.* Otherwise an interrupt could read a newer `ASKED`, store `seen`,
//!   and return to `arrive` overwriting `seen` with the older number.
//!
//! On bare hardware `Yield` is `core::convert::Infallible`, so every `?` optimizes away. The
//! exhaustive model in `tests/flush_model.rs` uses `Yield` to pause between individual operations
//! and explore every interleaving of these exact functions.
use carrick_wire::wrong;

/// Primitive operations on the flush protocol's shared words and CPU state.
pub trait FlushOps {
    type Yield;

    fn mask(&self);
    fn unmask(&self);
    fn load_asked(&self) -> Result<u64, Self::Yield>;
    fn fetch_add_asked(&self) -> Result<u64, Self::Yield>;
    fn load_next(&self, cpu: usize) -> Result<u64, Self::Yield>;
    fn store_next(&self, cpu: usize, space: u64) -> Result<(), Self::Yield>;
    fn load_active(&self, cpu: usize) -> Result<u64, Self::Yield>;
    fn store_active(&self, cpu: usize, space: u64) -> Result<(), Self::Yield>;
    fn load_seen(&self, cpu: usize) -> Result<u64, Self::Yield>;
    fn store_seen(&self, cpu: usize, num: u64) -> Result<(), Self::Yield>;
    fn load_table(&self, space: u64) -> Result<(), Self::Yield>;
    fn reload_current_table(&self) -> Result<(), Self::Yield>;
    fn flush_local(&self);
    fn flush_if_parked(&self, cpu: usize) -> Result<bool, Self::Yield>;
    fn send_flush_ipi(&self, mask: u64) -> Result<(), Self::Yield>;
    fn wait_hint(&self) -> Result<(), Self::Yield>;
}

/// Whose translations a flush is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Whose {
    /// A program's, by its first table's address.
    Space(u64),
    /// The kernel's. Every CPU may have them, whatever its space, from its first [`arrive`] on. Before that it is on none
    /// of the stacks that come and go.
    Kernel,
}

/// Checks `next` before `active` so a CPU switching into `space` cannot slip past the scan.
#[inline(always)]
pub fn has<O: FlushOps>(ops: &O, cpu: usize, whose: Whose) -> Result<bool, O::Yield> {
    let may = |space| match whose {
        Whose::Space(its) => space == its,
        Whose::Kernel => space != 0 && !wrong!(NobodyFlushesStacks),
    };
    Ok(may(ops.load_next(cpu)?) || may(ops.load_active(cpu)?))
}

/// Switches CPU `me` to `space` (or the kernel table) with interrupts masked.
#[inline(always)]
pub fn arrive<O: FlushOps>(ops: &O, me: usize, space: u64) -> Result<(), O::Yield> {
    ops.mask();
    ops.store_next(me, space)?;
    let seen = ops.load_asked()?;
    ops.load_table(space)?;
    ops.store_seen(me, seen)?;
    ops.store_active(me, space)?;
    ops.store_next(me, 0)?;
    ops.unmask();
    Ok(())
}

/// Answers another CPU's flush interrupt on CPU `me`.
#[inline(always)]
pub fn answer<O: FlushOps>(ops: &O, me: usize) -> Result<(), O::Yield> {
    let seen = ops.load_asked()?;
    ops.reload_current_table()?;
    ops.store_seen(me, seen)
}

/// Starts a flush from CPU `me`, returning `(asked_mask, ticket)`.
#[inline(always)]
pub fn start_flush<O: FlushOps>(
    ops: &O,
    me: usize,
    whose: Whose,
    cpus: usize,
) -> Result<(u64, u64), O::Yield> {
    let number = ops.fetch_add_asked()? + 1;
    let mut asked = 0;
    let cpus = if wrong!(AFlushAsks20) {
        cpus.min(20)
    } else {
        cpus
    };
    for id in 0..cpus {
        if !has(ops, id, whose)? {
            continue;
        }
        if id == me {
            ops.flush_local();
        } else if !ops.flush_if_parked(id)? {
            asked |= 1 << id;
        }
    }
    ops.send_flush_ipi(asked)?;
    Ok((asked, number))
}

/// Waits until every CPU in `asked` has acknowledged `number`, left the space, or been parked with
/// a host flush requested.
#[inline(always)]
pub fn wait_flush<O: FlushOps>(
    ops: &O,
    whose: Whose,
    asked: u64,
    number: u64,
    cpus: usize,
) -> Result<(), O::Yield> {
    for id in 0..cpus {
        if asked >> id & 1 == 0 || wrong!(AFlushWaitsForTheLast) && asked >> id != 1 {
            continue;
        }
        while ops.load_seen(id)? < number && has(ops, id, whose)? && !ops.flush_if_parked(id)? {
            ops.wait_hint()?;
        }
        if wrong!(AFlushWaitsForOne) {
            break;
        }
    }
    Ok(())
}
