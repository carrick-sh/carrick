//! [`Meeting`] itself, with known answers. A test that it helps believes what it says.
use carrick_bare::{AtLeast, Meeting};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::atomic::{
        AtomicU32,
        Ordering::{Relaxed, SeqCst},
    },
    thread,
};

const NAME: &str = "somebody looks while the shelf is empty";
/// What it says when it fails.
fn fails(test: impl FnOnce()) -> String {
    let why = catch_unwind(AssertUnwindSafe(test)).expect_err("it should have failed");
    let why = why.downcast::<String>().expect("words");
    assert!(why.contains(NAME), "it doesn't say which meeting: {why}");
    *why
}

/// The one that comes always finds the other in the middle, however long either of them takes.
#[test]
fn it_stays_until_the_other_has_come() {
    const ROUNDS: u32 = if cfg!(miri) { 50 } else { 100_000 };
    let meeting = Meeting::new(NAME);
    // Odd while the shelf is empty.
    let shelf = AtomicU32::new(0);
    thread::scope(|both| {
        both.spawn(|| {
            let mut gap = meeting.stays(ROUNDS);
            for _ in 0..ROUNDS {
                shelf.fetch_add(1, SeqCst);
                gap.stay();
                shelf.fetch_add(1, SeqCst);
            }
        });
        let mut gap = meeting.comes(ROUNDS);
        for round in 0..ROUNDS {
            gap.wait();
            assert_eq!(shelf.load(SeqCst), 2 * round + 1, "the other isn't there");
            gap.come();
        }
    })
}

/// The code that was to stop in the middle doesn't come there any more. Neither side passes, and neither waits for
/// ever.
#[test]
fn a_meeting_that_never_happens_has_a_name() {
    let meeting = Meeting::new(NAME);
    thread::scope(|both| {
        let waits = both.spawn(|| {
            fails(|| {
                let mut gap = meeting.comes(3);
                (0..3).for_each(|_| gap.come())
            })
        });
        let stays = fails(|| {
            let mut gap = meeting.stays(3);
            gap.stay();
            gap.stay();
        });
        assert!(stays.contains("as often as it had to"), "{stays}");
        assert!(stays.contains("left: 2"), "{stays}");
        let waits = waits.join().unwrap();
        assert!(waits.contains("gone, after 2 times"), "{waits}");
    });
}
#[test]
fn a_meeting_too_many_is_a_failure_too() {
    let meeting = Meeting::new(NAME);
    thread::scope(|both| {
        let comes = both.spawn(|| {
            fails(|| {
                let mut gap = meeting.comes(1);
                gap.come();
                gap.come();
            })
        });
        let stays = fails(|| {
            let mut gap = meeting.stays(1);
            gap.stay();
            gap.stay();
        });
        let comes = comes.join().unwrap();
        assert!(
            stays.contains("left: 2") && comes.contains("left: 2"),
            "{stays}, {comes}"
        );
    });
}
/// A side whose test has failed says no more, so nobody has to look for the first words.
#[test]
fn a_failure_in_the_middle_is_the_only_one_on_its_side() {
    let meeting = Meeting::new("this isn't what went wrong");
    fails(|| {
        let _gap = meeting.stays(3);
        panic!("{}", NAME.to_string())
    });
}
#[test]
fn nobody_takes_a_side_twice_or_for_nothing() {
    let meeting = Meeting::new(NAME);
    let why = fails(|| {
        meeting.comes(0);
    });
    assert!(why.contains("0 times prove nothing"), "{why}");
    let meeting = Meeting::new(NAME);
    let why = fails(|| {
        let _one = meeting.stays(1);
        meeting.stays(1);
    });
    assert!(why.contains("somebody has this side already"), "{why}");
}
#[test]
fn a_lower_bound_has_a_reason() {
    let why = fails(|| {
        let mut looks = AtLeast::times(2, NAME, "the first may be by chance");
        looks.saw();
    });
    assert!(why.contains("only 1 times"), "{why}");
    assert!(why.contains("because the first may be by chance"), "{why}");
    let mut looks = AtLeast::times(1, NAME, "once is enough");
    looks.saw();
    looks.saw();
}

/// What one side wrote before the meeting, the other may not see after it. So a barrier that is missing in between
/// is still missing. An x86-64 CPU never shows that, and an arm64 one hardly ever. Miri plays such a CPU.
#[test]
#[cfg_attr(not(miri), ignore = "only Miri keeps old values around")]
fn a_meeting_orders_nothing() {
    const ROUNDS: u32 = 500;
    let meeting = Meeting::new(NAME);
    let word = AtomicU32::new(0);
    thread::scope(|both| {
        both.spawn(|| {
            let mut gap = meeting.stays(ROUNDS);
            for round in 1..=ROUNDS {
                word.store(round, Relaxed);
                gap.stay();
            }
        });
        let mut gap = meeting.comes(ROUNDS);
        let mut old = AtLeast::times(
            1,
            "a word that was written before the meeting is still the old one after it",
            "a single one shows that nothing puts them in order",
        );
        for round in 1..=ROUNDS {
            gap.wait();
            if word.load(Relaxed) != round {
                old.saw()
            }
            gap.come();
        }
    })
}
