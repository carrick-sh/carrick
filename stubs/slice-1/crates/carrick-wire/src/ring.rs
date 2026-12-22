//! The one protocol without a lock: slot numbers on their way to the other side.
use crate::{Atomics, BadSlot, SLOTS, SlotId, index};
use core::sync::atomic::{
    AtomicU32,
    Ordering::{self, *},
    fence,
};

/// One number that two sides share, and the fence between them. The shipped ring uses the machine's.
/// The model uses loom's.
pub trait Shared {
    fn load(&self, o: Ordering) -> u32;
    fn store(&self, v: u32, o: Ordering);
    fn fence();
}
impl Shared for AtomicU32 {
    fn load(&self, o: Ordering) -> u32 {
        self.load(o)
    }
    fn store(&self, v: u32, o: Ordering) {
        self.store(v, o)
    }
    fn fence() {
        fence(SeqCst)
    }
}

/// The two counters and the places, whoever owns them. Both counters wrap, and `places` is a power
/// of two.
pub struct Ends<'a, A> {
    pub tail: &'a A,
    pub head: &'a A,
    pub places: &'a [A],
}
impl<A: Shared> Ends<'_, A> {
    fn place(&self, n: u32) -> &A {
        &self.places[n as usize & (self.places.len() - 1)]
    }
    pub fn push(&self, value: u32) -> bool {
        let tail = self.tail.load(Relaxed);
        self.place(tail).store(value, Relaxed);
        let early = crate::wrong!(PushDecidesFirst) && self.head.load(Relaxed) == tail;
        self.tail.store(tail.wrapping_add(1), crate::order!(Release, TailRelaxed));
        if crate::wrong!(PushDecidesFirst) {
            return early;
        }
        A::fence();
        self.head.load(Relaxed) == tail
    }
    pub fn pop(&self) -> Result<Option<u32>, BadSlot> {
        let head = self.head.load(Relaxed);
        let mut tail = self.tail.load(Acquire);
        if tail == head {
            A::fence();
            tail = self.tail.load(Acquire);
            if tail == head {
                return Ok(None);
            }
        }
        if tail.wrapping_sub(head) as usize > self.places.len() {
            return Err(BadSlot);
        }
        let value = self.place(head).load(Relaxed);
        self.head.store(head.wrapping_add(1), Release);
        Ok(Some(value))
    }
}

/// Slot numbers on their way from one side to the other. It has a place for every slot and a slot
/// is in one ring at most, so it can't overflow.
#[repr(C, align(128))]
pub struct Ring {
    /// Written by the sender.
    pub(crate) tail: AtomicU32,
    _pad: [AtomicU32; 31],
    /// Written by the receiver.
    pub(crate) head: AtomicU32,
    _pad2: [AtomicU32; 31],
    pub(crate) slots: [AtomicU32; SLOTS],
}
impl Ring {
    fn ends(&self) -> Ends<'_, AtomicU32> {
        Ends {
            tail: &self.tail,
            head: &self.head,
            places: &self.slots,
        }
    }
    /// One sender at a time. True if the other side may have stopped looking, and must be told.
    #[must_use]
    pub fn push(&self, slot: SlotId) -> bool {
        self.ends().push(slot.0)
    }
    /// One receiver. After `None`, the next `push` is sure to return true. What it returns is always
    /// below [`SLOTS`].
    pub fn pop(&self) -> Result<Option<SlotId>, BadSlot> {
        match self.ends().pop()? {
            Some(n) if index(n.into()) >= SLOTS => Err(BadSlot),
            n => Ok(n.map(SlotId)),
        }
    }
}
const _: () = assert!(SLOTS.is_power_of_two());
