//! The names of places, as a thread of the kernel gives them. The kernel itself is in `carrick-ladder`: `fake_linux` and `stumble`.
#![cfg(carrick_planted)]
use carrick_wire::{
    Doing::{Call, Fault},
    Errand, Kind, Place, Spots, Stumble, Stumbling, stumble_by,
};

/// A CPU refuses something by an old entry, and comes to two places meanwhile (#5482). Then the errand before it goes on where it was, the
/// next one gets the refusal's name, and nobody can be sent to a place that only the refusal had.
#[test]
fn a_refusal_gives_its_name_back() {
    let zeroed = Box::<Stumbling>::new_zeroed();
    // SAFETY: all of its fields are atomics, and the loader leaves them zero too.
    let test: &Stumbling = Box::leak(unsafe { zeroed.assume_init() });
    stumble_by(test);
    let place = |errand, step| Place {
        who: 1,
        errand,
        step,
    };
    // By chance each place of a kind may stand for any of it. So the refusal's does in some of these.
    for seed in 0..32 {
        test.begin(Stumble::WaitOnce, Spots::Nowhere { seed });
        test.launches();
        let errand = Errand::new();
        let comes = || assert!(!errand.stumbles(Stumble::WaitOnce), "nowhere");
        errand.is(Fault);
        comes();
        errand.is(Fault);
        comes();
        comes();
        errand.was_none();
        comes();
        errand.is(Call(7));
        comes();
        errand.is(Fault);
        comes();

        let its: Vec<_> = test.list().expect("they are few").collect();
        let want = [place(1, 0), place(1, 1), place(2, 0), place(3, 0)];
        assert_eq!(its, want, "whose places have which names");
        let mut kinds: Vec<_> = test.kinds().expect("they are few").collect();
        kinds.sort_by_key(|its| (its.first.errand, its.first.step));
        for its in &kinds {
            // The call has the refusal's name now, and is of another kind.
            let is_a_call = its.kind.doing != Fault;
            let is_there = want.contains(&its.any) && is_a_call == (its.any.errand == 2);
            assert!(is_there, "a kind names a place that nobody has: {its:?}")
        }
        let kind = |doing, step| Kind {
            who: 1,
            doing,
            step,
        };
        let found: Vec<_> = (kinds.iter().map(|its| (its.kind, its.all, its.first))).collect();
        let want = [
            (kind(Fault, 0), 2, place(1, 0)),
            (kind(Fault, 1), 1, place(1, 1)),
            (kind(Call(7), 0), 1, place(2, 0)),
        ];
        assert_eq!(found, want, "how many there are of each kind")
    }
}
