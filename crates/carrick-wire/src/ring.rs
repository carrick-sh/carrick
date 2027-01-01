//! Slot numbers on their way from one side to the other, without a lock.
//!
//! The sender writes the place, then the tail, then a full fence, and then reads the head. The receiver
//! writes the head, then the fence, and then reads the tail again before it stops looking. So one of
//! them sees the other: the receiver finds the number, or the sender learns that nobody may be looking
//! any more, and that it must tell the other side.
//!
//! `model.rs` tries that in every order, with this same `push` and `pop`. `tests/slots.rs` runs the ring on
//! real CPUs.
use crate::{
    BadSlot, SLOTS, SlotId, builds_if, index, laid_out, order,
    reason::{because, check, must},
    wrong,
};
use core::{
    mem::offset_of,
    sync::atomic::{
        AtomicU32, AtomicU64,
        Ordering::{self, Acquire, Relaxed, Release, SeqCst},
        fence,
    },
};

/// What a ring needs of a number that both sides see. It is an [`AtomicU32`], or a model's. For a count of bytes it is
/// an [`AtomicU64`].
pub trait Shared<N = u32> {
    fn load(&self, order: Ordering) -> N;
    fn store(&self, value: N, order: Ordering);
    fn fetch_add(&self, value: N, order: Ordering) -> N;
    fn fetch_sub(&self, value: N, order: Ordering) -> N;
    /// A full fence. What comes before it is seen before what comes after it.
    fn fence();
}
macro_rules! shared { ($($atomic:ident is $number:ident;)*) => { $(
    impl Shared<$number> for $atomic {
        #[inline]
        fn load(&self, order: Ordering) -> $number {
            let relaxed = wrong!(RealLoadsAreRelaxed);
            $atomic::load(self, if relaxed { Relaxed } else { order })
        }
        #[inline]
        fn store(&self, value: $number, order: Ordering) {
            let relaxed = wrong!(RealStoresAreRelaxed);
            $atomic::store(self, value, if relaxed { Relaxed } else { order });
        }
        #[inline]
        fn fetch_add(&self, value: $number, order: Ordering) -> $number {
            let relaxed = wrong!(RealStoresAreRelaxed);
            $atomic::fetch_add(self, value, if relaxed { Relaxed } else { order })
        }
        #[inline]
        fn fetch_sub(&self, value: $number, order: Ordering) -> $number {
            let relaxed = wrong!(RealStoresAreRelaxed);
            $atomic::fetch_sub(self, value, if relaxed { Relaxed } else { order })
        }
        #[inline]
        fn fence() {
            fence(SeqCst);
        }
    }
)* } }
shared! {
    AtomicU32 is u32;
    AtomicU64 is u64;
}

/// A ring, wherever its parts lie. Both numbers only grow, and wrap. The number of places is a power of
/// two, so that they still name the right place after that.
///
/// There is a place for every number that can be sent, and each is in the ring once at most. So it can't
/// overflow, and `push` never asks for room.
pub struct Ends<'a, A> {
    /// How many were ever sent. Only the sender writes it.
    pub tail: &'a A,
    /// How many were ever received. Only the receiver writes it.
    pub head: &'a A,
    pub places: &'a [A],
}
impl<A: Shared> Ends<'_, A> {
    /// See [`Ring::push`].
    #[must_use]
    pub fn push(&self, number: u32) -> bool {
        // Only we write it. The other side could, but whatever is there leads to one of the places.
        let tail = self.tail.load(Relaxed);
        let too_soon = wrong!(PushDecidesFirst) && self.head.load(Relaxed) == tail;
        if wrong!(TailBeforePlace) {
            self.tail.store(self.after(tail), Release);
        }
        self.place(tail).store(number, Relaxed);
        self.tail
            .store(self.after(tail), order!(Release, TailRelaxed));
        if wrong!(PushDecidesFirst) {
            return too_soon;
        }
        if !wrong!(PushWithoutFence) {
            A::fence();
        }
        // If it had taken all that came before this one, that may have been its last look.
        self.head.load(Relaxed) == tail
    }
    /// See [`Ring::pop`].
    pub fn pop(&self) -> Result<Option<u32>, BadSlot> {
        let head = self.head.load(Relaxed);
        let waiting = || {
            let tail = self.tail.load(order!(Acquire, LookRelaxed));
            tail.wrapping_sub(head)
        };
        let mut n = waiting();
        if n == 0 && !wrong!(PopNeverLooksAgain) {
            // The head was written when the last one was taken. A sender who missed that is seen now.
            if !wrong!(PopWithoutFence) {
                A::fence();
            }
            n = waiting();
        }
        if n == 0 {
            return Ok(None);
        }
        if index(n.into()) > self.places.len() && !crate::wrong!(TailTooFarPasses) {
            return Err(BadSlot);
        }
        let number = self.place(head).load(Relaxed);
        // It says that we have looked, and not that the place is free. Nobody writes there before this
        // number has come back through the other ring, and that is what orders the two.
        self.head.store(self.after(head), Relaxed);
        if index(number.into()) < self.places.len() || crate::wrong!(NoSuchSlotPasses) {
            Ok(Some(number))
        } else {
            Err(BadSlot)
        }
    }
    /// The count after this one.
    fn after(&self, count: u32) -> u32 {
        let next = count.wrapping_add(1);
        if wrong!(CountersStopAtTheTable) {
            let places = u32::try_from(self.places.len()).unwrap_or(0);
            return next & places.wrapping_sub(1);
        }
        next
    }
    fn place(&self, count: u32) -> &A {
        let places = self.places.len();
        check(
            places.is_power_of_two(),
            because(
                "a ring's places are a power of two",
                "the only ring outside of a model is `Ring`, and below the compiler checks its number of places",
            ),
        );
        let place = index(count.into()) & places.wrapping_sub(1);
        must(
            self.places.get(place),
            because(
                "a place outside its ring",
                "it's cut to their number, and the check above says that this is a power of two",
            ),
        )
    }
}

/// Slot numbers on their way from one side to the other. It has a place for every slot and a slot
/// is in one ring at most, so it can't overflow.
#[repr(C, align(128))]
pub struct Ring {
    /// Written by the sender.
    tail: AtomicU32,
    _pad: [AtomicU32; 31],
    /// Written by the receiver.
    head: AtomicU32,
    _pad2: [AtomicU32; 31],
    slots: [AtomicU32; SLOTS],
}
impl Ring {
    /// How many have been sent, and nobody has taken them yet. Only to show it to somebody: it may have changed already.
    ///
    /// Bare: a count of numbers in the ring.
    pub fn waiting(&self) -> u32 {
        if wrong!(NothingLiesInARing) {
            return 0;
        }
        let head = self.head.load(Relaxed);
        self.tail.load(Relaxed).wrapping_sub(head)
    }
    fn ends(&self) -> Ends<'_, AtomicU32> {
        Ends {
            tail: &self.tail,
            head: &self.head,
            places: &self.slots,
        }
    }
    /// One sender at a time. True if the other side may have stopped looking, and must be told.
    ///
    /// Whoever pops the number sees everything that was written before this, the slot above all.
    #[must_use]
    pub fn push(&self, slot: SlotId) -> bool {
        self.ends().push(slot.0)
    }
    /// One receiver at a time. After `None`, the next `push` returns true. What it returns is always
    /// below [`SLOTS`].
    ///
    /// It fails if the other side claims to have sent more than there are slots, or a slot that isn't
    /// there. But both numbers lie in the guest's memory, and a captured kernel can move them while the
    /// host pops. So it can send a slot that is out already, and it can go on for ever. Whoever loops over
    /// this for the host keeps track of the slots, and takes at most [`SLOTS`] for one doorbell.
    pub fn pop(&self) -> Result<Option<SlotId>, BadSlot> {
        Ok(self.ends().pop()?.map(SlotId))
    }
}

const _: () = {
    builds_if(
        SLOTS.is_power_of_two(),
        "a ring's places are a power of two",
    );
    laid_out(offset_of!(Ring, tail) == 0 && offset_of!(Ring, head) == 128);
    laid_out(offset_of!(Ring, slots) == 256 && size_of::<Ring>() == 256 + SLOTS * 4);
};
