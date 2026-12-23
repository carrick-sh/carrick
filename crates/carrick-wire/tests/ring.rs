//! The ring with the CPU's own numbers. `src/model.rs` has every order, but with numbers of its own, and an x86-64
//! CPU keeps more order than it was asked for. So Miri runs this, and sees whether the orders arrive. `slots.rs`
//! has the whole table, and that is too much for it.
use carrick_wire::{Ends, Gpa, Racy, Span};
use std::{array, cell::Cell, sync::atomic::AtomicU32, thread};

const PLACES: usize = 4;
/// The only one that is sent. A place that nobody has written to has it too, so whoever reads a place too early
/// still gets the right number. What is wrong then is the slot, whichever side was faster.
const NUMBER: u32 = 0;

/// Its tail, its head, and its places.
#[derive(Default)]
struct Ring([AtomicU32; 2 + PLACES]);
impl Ring {
    fn ends(&self) -> Ends<'_, AtomicU32> {
        let [tail, head, places @ ..] = &self.0;
        Ends { tail, head, places }
    }
    fn send(&self) {
        let _nobody_sleeps = self.ends().push(NUMBER);
    }
    fn receive(&self) {
        while self.ends().pop() != Ok(Some(NUMBER)) {
            thread::yield_now()
        }
    }
}
/// Plain memory. Whoever has the number uses it.
struct Slot(Cell<u32>);
// SAFETY: the number is on one side at a time.
unsafe impl Sync for Slot {}

/// Whoever receives the number sees what the other side wrote before it sent it.
#[test]
fn what_belongs_to_a_number_comes_with_it() {
    /// Each place has its turn three times.
    const ROUNDS: u32 = 3 * PLACES as u32;
    let (there, back) = (&Ring::default(), &Ring::default());
    let slot = &Slot(Cell::new(0));
    let mut found = Vec::new();
    thread::scope(|s| {
        s.spawn(move || {
            for _ in 0..ROUNDS {
                there.receive();
                slot.0.set(slot.0.get() + 1);
                back.send()
            }
        });
        for round in 0..ROUNDS {
            slot.0.set(10 * round);
            there.send();
            back.receive();
            found.push(slot.0.get())
        }
    });
    // Only now, because neither side can go on without the other.
    let want: Vec<_> = (0..ROUNDS).map(|round| 10 * round + 1).collect();
    assert_eq!(found, want);
}

/// A program writes on while the host has its `Send`. Whoever sees how much that was sees the bytes too.
#[test]
fn what_was_written_comes_with_its_number() {
    #[repr(align(128))]
    struct Bytes([u8; 128]);
    const ALL: usize = 12;
    let mut memory = Bytes([0; 128]);
    let racy = Racy::of(&mut memory.0);
    let sends: &carrick_wire::Slot = racy.view(0).unwrap();
    let ring = Span {
        at: Gpa(0),
        len: ALL as u32,
    };
    let bytes: &[Slot; ALL] = &array::from_fn(|_| Slot(Cell::new(0)));
    let mut found = Vec::new();
    thread::scope(|s| {
        s.spawn(move || {
            for (n, byte) in (1..).zip(bytes) {
                byte.0.set(n);
                sends.wrote(n.into())
            }
        });
        while found.len() < ALL {
            let piece = sends.waiting(ring, found.len() as u64).unwrap();
            let new = &bytes[found.len()..][..piece.len as usize];
            found.extend(new.iter().map(|byte| byte.0.get()));
            thread::yield_now()
        }
    });
    let want: Vec<_> = (1..=ALL as u32).collect();
    assert_eq!(found, want);
}
