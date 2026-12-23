//! The ring with the CPU's own numbers. `src/model.rs` has every order, but with numbers of its own, and an x86-64
//! CPU keeps more order than it was asked for. So Miri runs this, and sees whether the orders arrive. `slots.rs`
//! has the whole table, and that is too much for it.
use carrick_wire::Ends;
use std::{cell::UnsafeCell, sync::atomic::AtomicU32, thread};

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
/// Plain bytes for each number. Whoever has the number may use them.
struct Slots([UnsafeCell<u32>; PLACES]);
// SAFETY: a number is on one side at a time.
unsafe impl Sync for Slots {}
impl Slots {
    /// # Safety
    /// The caller has the number.
    unsafe fn change(&self, number: u32, change: impl FnOnce(u32) -> u32) {
        let slot = self.0[number as usize].get();
        // SAFETY: the caller's.
        unsafe { slot.write(change(slot.read())) }
    }
}

/// What the other side wrote before it sent the number.
#[test]
fn what_belongs_to_a_number_comes_with_it() {
    const ROUNDS: u32 = 3 * PLACES as u32;
    let (there, back) = (Ring::default(), Ring::default());
    let slots = Slots(Default::default());
    thread::scope(|s| {
        s.spawn(|| {
            for _ in 0..ROUNDS {
                let number = there.next();
                // SAFETY: it has just come.
                unsafe { slots.change(number, |was| was + 1) };
                back.send(number)
            }
        });
        for round in 0..ROUNDS {
            let number = round % PLACES as u32;
            // SAFETY: it has come back, or was never sent.
            unsafe { slots.change(number, |_| round) };
            there.send(number);
            assert_eq!(back.next(), number);
            let mut found = 0;
            // SAFETY: it has just come back.
            unsafe {
                slots.change(number, |now| {
                    found = now;
                    now
                })
            };
            assert_eq!(found, round + 1, "what the other side wrote");
        }
    });
}
