//! A state that knows who waits for it, and the one place beside its queue. The memory that runs out needs both (#4980).
use super::{platform::*, scenarios, stops};
use crate::*;
use std::sync::Arc;

scenarios! {
    the_first_one_leaves = one_of_three_leaves(0), Some(1);
    one_in_the_middle_leaves = one_of_three_leaves(1), Some(1);
    one_at_the_end_leaves = one_of_three_leaves(2), Some(1);
    the_last_one_leaves = the_last_one_leaves(), Some(3);
    nobody_is_picked_for_one_who_is_killed = nobody_is_picked_for_one_who_is_killed(), Some(2);
    whoever_is_killed_already_doesnt_wait = whoever_is_killed_already_doesnt_wait(), None;
    a_frame_beside_a_kill = a_frame_beside_a_kill(), Some(1);
    whoever_is_beside_is_asked_last = whoever_is_beside_is_asked_last(), Some(3);
    whoever_is_beside_goes_in_the_hold_that_queues = whoever_is_beside_goes_in_the_hold_that_queues(), None;
    even_a_last_word_ends = even_a_last_word_ends(), None;
    a_last_word_outlives_a_kill = a_last_word_outlives_a_kill(), None;
    killed_with_a_change = killed_with_a_change(), Some(3);
}
stops! {
    two_beside_one_queue = two_beside_one_queue(), "somebody waits beside this queue already";
}

/// Frames, and who stands in line for one. As the first one comes, it notes what is on its way just then, and only that may help it.
#[derive(Default)]
struct Row {
    free: u32,
    /// So many stand here.
    long: u32,
    /// Is something on its way? And was it, when the first one became the first?
    comes: bool,
    first_waits: bool,
    picked: u32,
}
#[derive(Clone, Copy, Debug)]
enum Want {
    AFrame,
    /// Somebody stands here, and nothing is there for him or on its way.
    Dry,
    /// Exactly so many stand here.
    Long(u32),
    /// A frame that nobody in line takes.
    Spare,
}
impl State for Row {
    type Shared = ();
    type Want = Want;
    type Got = ();
    const NAME: &'static str = "a row";
    const FIFO: bool = true;
    const KNOWS_ITS_LINE: bool = true;
    fn in_line(&self) -> u32 {
        self.long
    }
    fn ready(&self, _: &(), want: &Want) -> bool {
        match *want {
            Want::AFrame | Want::Spare => self.free > 0,
            Want::Dry => self.long > 0 && self.free == 0 && !self.first_waits,
            Want::Long(n) => self.long == n,
        }
    }
    fn take(&mut self, _: &(), want: &Want) {
        match want {
            Want::AFrame => {
                self.free -= 1;
                self.goes(Stood::First)
            }
            Want::Spare => self.free -= 1,
            Want::Dry => self.picked += 1,
            Want::Long(_) => (),
        }
    }
    fn left(&mut self, _: &(), _: &Want, stood: Stood) {
        self.goes(stood)
    }
}
impl UnlessKilled for Row {}
impl Row {
    fn comes(&mut self) {
        if self.long == 0 {
            self.first_waits = self.comes
        }
        self.long += 1
    }
    fn goes(&mut self, stood: Stood) {
        self.long -= 1;
        if stood == Stood::First {
            self.first_waits = self.comes
        }
    }
}

type TheRow<const SHIPS: bool> = G<Row, SHIPS>;
fn stands<const SHIPS: bool, H: MayAllocate>(
    row: &TheRow<SHIPS>,
    at: &mut At<'_, H>,
    me: &Current<'_, Loom<SHIPS>>,
    hears: Hears,
) -> Result<(), Killed> {
    row.wait_unless_killed(at, me, Want::AFrame, hears, Row::comes)
}
fn frees<const SHIPS: bool>(row: &TheRow<SHIPS>, n: u32) {
    row.with(&mut top(), |row, _| row.free += n)
}
fn long<const SHIPS: bool>(row: &TheRow<SHIPS>) -> u32 {
    row.with(&mut top(), |row, _| row.long)
}
/// For whoever waits beside the queue: the three words of a [`World`] are the others'.
fn one_more<const SHIPS: bool>() -> Arc<Word<Loom<SHIPS>>> {
    Arc::new(Word::new(Seat::new()))
}
/// This CPU's thread waits beside the queue.
fn beside<const SHIPS: bool>(row: &TheRow<SHIPS>, word: &Word<Loom<SHIPS>>, want: Want) {
    // SAFETY: one thread of the scenario uses it.
    let me = unsafe { Current::new(word) };
    row.wait_beside(&mut top(), &me, want)
}

/// Three stand in line, in this order, and one of them is killed. Something is on its way that wasn't when the first one came. So whoever is
/// the first after this waits for it only if that one became the first now.
fn one_of_three_leaves<const SHIPS: bool>(who: usize) {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let word = one_more::<SHIPS>();
    let threads = [0, 1, 2].map(|i| {
        let t = go!([w, row] stands(&row, &mut top(), &w.me(i), Hears::EachKill));
        beside(&row, &word, Want::Long(i as u32 + 1));
        Some(t)
    });
    let mut threads = threads;
    row.with(&mut top(), |row, _| row.comes = true);
    w.kill(who);
    assert!(join(threads[who].take().unwrap()).is_err(), "nothing came");
    row.with(&mut top(), |row, _| {
        assert_eq!(row.long, 2, "somebody is still in line");
        assert_eq!(
            row.first_waits,
            who == 0,
            "the next one goes by what another has noted"
        );
    });
    frees(&row, 2);
    for t in threads.into_iter().flatten() {
        assert!(join(t).is_ok(), "nobody has killed it")
    }
    assert_eq!(long(&row), 0, "somebody is still in line")
}
/// Somebody waits beside the queue until nobody stands there any more. The last one goes by a kill, so no `take` says so.
fn the_last_one_leaves<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let word = one_more::<SHIPS>();
    let t = go!([w, row] stands(&row, &mut top(), &w.me(0), Hears::EachKill));
    beside(&row, &word, Want::Long(1));
    let k = go!([w] w.kill(0));
    beside(&row, &word, Want::Long(0));
    join(k);
    assert!(join(t).is_err(), "nothing came")
}
/// The only one in line is killed, and right after that nothing is on its way any more. That's no reason to pick, whether it has left the
/// line yet or not. For the next one who comes, it is.
fn nobody_is_picked_for_one_who_is_killed<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let word = one_more::<SHIPS>();
    row.with(&mut top(), |row, _| row.comes = true);
    let t = go!([w, row] stands(&row, &mut top(), &w.me(0), Hears::EachKill));
    beside(&row, &word, Want::Long(1));
    let picker = go!([row, word] beside(&row, &word, Want::Dry));
    w.kill(0);
    row.with(&mut top(), |row, _| {
        (row.comes, row.first_waits) = (false, false)
    });
    assert!(join(t).is_err(), "nothing came");
    let picked = row.with(&mut top(), |row, _| row.picked);
    assert_eq!(picked, 0, "it picks, and nobody wants anything");
    let t = go!([w, row] stands(&row, &mut top(), &w.me(1), Hears::EachKill));
    join(picker);
    frees(&row, 1);
    assert!(join(t).is_ok(), "nobody has killed it")
}
fn whoever_is_killed_already_doesnt_wait<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    w.kill(0);
    let r = stands(&row, &mut top(), &w.me(0), Hears::EachKill);
    assert!(r.is_err(), "nothing came");
    assert_eq!(long(&row), 0, "somebody is still in line")
}
/// Two stand in line. A frame comes just as the first one is killed. One of them gets it, and nobody else has to bring another.
fn a_frame_beside_a_kill<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let word = one_more::<SHIPS>();
    let first = go!([w, row] {
        let got = stands(&row, &mut top(), &w.me(0), Hears::EachKill);
        // It ends, and gives back what it has.
        if got.is_ok() {
            frees(&row, 1)
        }
    });
    beside(&row, &word, Want::Long(1));
    let second = go!([w, row] stands(&row, &mut top(), &w.me(1), Hears::EachKill));
    beside(&row, &word, Want::Long(2));
    let k = go!([w] w.kill(0));
    frees(&row, 1);
    join(k);
    join(first);
    assert!(join(second).is_ok(), "nobody has killed it");
    row.with(&mut top(), |row, _| {
        assert_eq!(row.long, 0, "somebody is still in line");
        assert_eq!(row.free, 0, "I4: a frame was lost or made up")
    })
}
/// Both could take the frame. The first in line gets it, and whoever is beside the queue the next one.
fn whoever_is_beside_is_asked_last<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let has = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let t = go!([w, row, has] {
        stands(&row, &mut top(), &w.me(0), Hears::EachKill).expect("nobody has killed it");
        has.store(true, std::sync::atomic::Ordering::SeqCst);
        frees(&row, 1)
    });
    let word = one_more::<SHIPS>();
    beside(&row, &word, Want::Long(1));
    let giver = go!([row] frees(&row, 1));
    beside(&row, &word, Want::Spare);
    assert!(
        has.load(std::sync::atomic::Ordering::SeqCst),
        "whoever is beside the queue went before the first in line"
    );
    join(giver);
    join(t)
}
/// The picker sleeps. Somebody comes, and nothing is there or on its way: in that same hold it's the picker's turn.
fn whoever_is_beside_goes_in_the_hold_that_queues<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let p = go!([row] {
        beside(&row, &one_more::<SHIPS>(), Want::Dry);
        frees(&row, 1)
    });
    let r = stands(&row, &mut top(), &w.me(0), Hears::EachKill);
    assert!(r.is_ok(), "nobody has killed it");
    join(p)
}
/// A thread has been killed, and stays for its last word. Its memory is marked before it comes to the line, or while it stands there.
fn even_a_last_word_ends<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    w.kill(0);
    let mark = go!([w] w.word[0].kill_at_once(&mut top()));
    let r = stands(&row, &mut top(), &w.me(0), Hears::OnlyAtOnce);
    assert!(r.is_err(), "nothing came");
    assert!(w.word[0].alive().is_err());
    assert_eq!(long(&row), 0, "somebody is still in line");
    join(mark)
}
/// The same without the mark. Somebody kills it once more, and it stays all the same.
fn a_last_word_outlives_a_kill<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    w.kill(0);
    let k = go!([w, row] {
        w.kill(0);
        frees(&row, 1)
    });
    let r = stands(&row, &mut top(), &w.me(0), Hears::OnlyAtOnce);
    assert!(r.is_ok(), "a kill has ended a last word");
    join(k)
}
/// It has the change of its memory, and is halfway through when it needs a frame. A kill ends that wait. It puts back what it had begun, and
/// whoever has the change next sees nothing of it.
fn killed_with_a_change<const SHIPS: bool>() {
    let (w, row) = (World::<SHIPS>::new(), gate(Row::default()));
    let change = Arc::new(Mutex::<bool, ChangeL, Loom<SHIPS>>::new(false));
    let word = one_more::<SHIPS>();
    let forks = go!([w, row, change] {
        change.with_prompt(&mut top(), &w.me(0), |is_halfway, at| {
            *is_halfway = true;
            let got = stands(&row, at, &w.me(0), Hears::EachKill);
            *is_halfway = false;
            got
        })
    });
    beside(&row, &word, Want::Long(1));
    let other = go!([w, change] {
        change.with_prompt(&mut top(), &w.me(1), |is_halfway, _| {
            assert!(!*is_halfway, "it sees half a change")
        })
    });
    w.kill(0);
    assert!(join(forks).is_err(), "nothing came");
    join(other);
    assert_eq!(long(&row), 0, "somebody is still in line")
}
fn two_beside_one_queue<const SHIPS: bool>() {
    let row = gate::<_, SHIPS>(Row::default());
    let one = go!([row] beside(&row, &one_more::<SHIPS>(), Want::Long(1)));
    beside(&row, &one_more::<SHIPS>(), Want::Long(1));
    join(one)
}
