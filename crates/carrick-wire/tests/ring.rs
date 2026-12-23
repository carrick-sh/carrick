//! The ring with the CPU's own numbers. `src/model.rs` has every order, but with numbers of its own, and an x86-64
//! CPU keeps more order than it was asked for. So Miri runs this, and sees whether the orders arrive. `slots.rs`
//! has the whole table, and that is too much for it.
use carrick_wire::Ends;
use std::{cell::Cell, sync::atomic::AtomicU32, thread};

const PLACES: usize = 4;
/// Its tail, its head, and its places.
#[derive(Default)]
struct Ring([AtomicU32; 2 + PLACES]);
impl Ring {
    fn ends(&self) -> Ends<'_, AtomicU32> {
        let [tail, head, places @ ..] = &self.0;
        Ends { tail, head, places }
    }
    fn send(&self, number: u32) {
        let _nobody_sleeps = self.ends().push(number);
    }
    fn next(&self) -> u32 {
        loop {
            if let Some(number) = self.ends().pop().expect("a number that was sent") {
                return number;
            }
            thread::yield_now()
        }
    }
}
/// A plain number that belongs to each number in the ring.
struct Slots([Cell<u32>; PLACES]);
// SAFETY: a number is on one side at a time, and only that side uses what belongs to it.
unsafe impl Sync for Slots {}
impl Slots {
    fn of(&self, number: u32) -> &Cell<u32> {
        &self.0[number as usize]
    }
}

/// What the other side wrote before it sent the number.
#[test]
fn what_belongs_to_a_number_comes_with_it() {
    const ROUNDS: u32 = 3 * PLACES as u32;
    let (there, back) = (Ring::default(), Ring::default());
    let slots = &Slots(Default::default());
    thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..ROUNDS {
                let number = there.next();
                let slot = slots.of(number);
                slot.set(slot.get() + 1);
                back.send(number)
            }
        });
        for round in 0..ROUNDS {
            let number = round % PLACES as u32;
            slots.of(number).set(round);
            there.send(number);
            assert_eq!(back.next(), number);
            assert_eq!(slots.of(number).get(), round + 1);
        }
    });
}
