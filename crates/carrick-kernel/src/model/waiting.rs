//! Loom model for [`WaitingAt`]: a thread sleeps in call A, wakes, and sleeps in call B beside
//! a concurrent reader. The reader must never observe a mixture of A and B.
use super::platform::Loom;
use crate::{RegWord, WaitingAt, WaitingIn};
use loom::{sync::Arc, thread};

const CALL_A: WaitingIn = WaitingIn::Call {
    nr: RegWord::new(10),
    args: [
        RegWord::new(11),
        RegWord::new(12),
        RegWord::new(13),
        RegWord::new(14),
        RegWord::new(15),
        RegWord::new(16),
    ],
    sp: RegWord::new(0x1000),
    pc: RegWord::new(0x2000),
};

const CALL_B: WaitingIn = WaitingIn::Call {
    nr: RegWord::new(20),
    args: [
        RegWord::new(21),
        RegWord::new(22),
        RegWord::new(23),
        RegWord::new(24),
        RegWord::new(25),
        RegWord::new(26),
    ],
    sp: RegWord::new(0x3000),
    pc: RegWord::new(0x4000),
};

const FAULT_C: WaitingIn = WaitingIn::Other {
    sp: RegWord::new(0x5000),
    pc: RegWord::new(0x6000),
};

#[test]
fn reader_never_sees_a_mixture_of_two_calls() {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(2);
    b.check(|| {
        let slot = Arc::new(WaitingAt::<Loom<true>>::new());
        let writer_slot = slot.clone();
        let writer = thread::spawn(move || {
            let odd1 = writer_slot.enter(CALL_A);
            writer_slot.leave(odd1);
            let odd2 = writer_slot.enter(CALL_B);
            writer_slot.leave(odd2);
        });
        let got = slot.read();
        writer.join().unwrap();
        assert!(
            matches!(got, None | Some(CALL_A) | Some(CALL_B)),
            "reader saw a mixture of two sleeps: {got:?}"
        );
    });
}

#[test]
fn reader_never_sees_a_mixture_of_call_and_fault() {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(2);
    b.check(|| {
        let slot = Arc::new(WaitingAt::<Loom<true>>::new());
        let writer_slot = slot.clone();
        let writer = thread::spawn(move || {
            let odd1 = writer_slot.enter(CALL_A);
            writer_slot.leave(odd1);
            let odd2 = writer_slot.enter(FAULT_C);
            writer_slot.leave(odd2);
        });
        let got = slot.read();
        writer.join().unwrap();
        assert!(
            matches!(got, None | Some(CALL_A) | Some(FAULT_C)),
            "reader saw a mixture of call and fault: {got:?}"
        );
    });
}
