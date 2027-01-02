//! What a thread has let go ends in parts, and it finishes them before it sleeps for long. By then it stands in its queues, so anything may
//! happen to its wait between two parts.
use super::{platform::*, scenarios, stops};
use crate::*;
use core::{
    cell::Cell,
    convert::Infallible,
    ops::ControlFlow,
    pin::{Pin, pin},
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};
use std::{boxed::Box, sync::Arc};

scenarios! {
    a_wake_between_two_parts = a_wake_between_two_parts(), Some(3);
    a_kill_between_two_parts = a_kill_between_two_parts(), Some(3);
    its_time_is_over_between_two_parts = its_time_is_over_between_two_parts(), Some(3);
    the_drain_leaves_a_rest = the_drain_leaves_a_rest(), Some(3);
    a_sleeper_waits_for_its_own_rest = a_sleeper_waits_for_its_own_rest(InLine), None;
    a_rearming_sleeper_waits_for_its_own_rest = a_sleeper_waits_for_its_own_rest(Rearming), None;
    a_sleeper_at_two_gates_waits_for_its_own_rest = a_sleeper_waits_for_its_own_rest(AtTwoGates), None;
    a_sleeper_beside_a_line_waits_for_its_own_rest = a_sleeper_waits_for_its_own_rest(BesideTheLine), None;
    a_grant_ends_the_finishing = its_wait_is_over_after_a_part(Over::Granted), None;
    a_kill_doesnt_end_the_finishing = its_wait_is_over_after_a_part(Over::Killed), None;
    a_kill_comes_behind_a_grant = a_kill_comes_behind_a_grant(), Some(3);
    a_short_sleep_and_then_a_long_one = a_short_sleep_and_then_a_long_one(), Some(3);
    a_wake_before_it_rearms_leaves_no_place = a_wake_before_it_rearms(false), Some(3);
    a_wake_before_it_rearms_and_another_wait = a_wake_before_it_rearms(true), Some(3);
    a_drain_and_then_a_long_sleep = a_drain_and_then_a_long_sleep(), Some(3);
}

stops! {
    another_cpu_stands_still_from_part_to_part = looks_once_beside_three_parts(3), "parts were done as this CPU looked: 3";
}

/// What a model must come to without any forced switch: a pause is a place where another CPU may go on for free.
mod free {
    macro_rules! tests { ($($mode:ident = $ships:literal;)*) => { $(mod $mode {
        use crate::model::{platform::whole, rest::looks_once_beside_three_parts};
        #[test]
        fn another_cpu_comes_after_the_first_part() {
            comes("another_cpu_comes_after_the_first_part", "parts were done as this CPU looked: 1", || {
                whole(|| looks_once_beside_three_parts::<$ships>(1))
            })
        }
        #[test]
        fn another_cpu_comes_after_the_second_part() {
            comes("another_cpu_comes_after_the_second_part", "parts were done as this CPU looked: 2", || {
                whole(|| looks_once_beside_three_parts::<$ships>(2))
            })
        }
        fn comes(name: &str, why: &str, order: fn()) {
            carrick_model::stops_within(&std::format!("{}::{name}", module_path!()), Some(0), why, order)
        }
    })* } }
    tests! {
        many = false;
        ships = true;
    }
}

type Last = Box<dyn FnOnce(&mut At<'_, Drain>)>;
/// Something that ends in so many parts. It belongs to one thread.
#[repr(C)]
struct Parts<const SHIPS: bool> {
    next: NextPart,
    left: Cell<u32>,
    done: Arc<AtomicU32>,
    last: Cell<Option<Last>>,
}
impl<const SHIPS: bool> Parts<SHIPS> {
    /// Returns the count of parts that are done.
    fn in_so_many(left: u32, last: Option<Last>) -> (NonNull<Errand>, Arc<AtomicU32>) {
        let done = Arc::new(AtomicU32::new(0));
        let parts: Self = Parts {
            next: NextPart::new(Self::does_one),
            left: Cell::new(left),
            done: done.clone(),
            last: Cell::new(last),
        };
        (NonNull::from(Box::leak(Box::new(parts))).cast(), done)
    }
    fn does_one(errand: NonNull<Errand>, at: &mut At<'_, Drain>) {
        // SAFETY: `in_so_many` made it, and it's there until its last part is done.
        let this = unsafe { errand.cast::<Self>().as_ref() };
        this.done.fetch_add(1, Relaxed);
        this.left.set(this.left.get() - 1);
        if this.left.get() > 0 {
            // SAFETY: it's on no list, and it stays until its next part.
            return unsafe { Loom::<SHIPS>::drain_list(|list| list.push_rest(errand)) };
        }
        if let Some(last) = this.last.take() {
            last(at)
        }
        // SAFETY: that was the last part, and nobody else has it.
        drop(unsafe { Box::from_raw(errand.cast::<Self>().as_ptr()) })
    }
}
/// From now on this thread has so many parts to finish.
pub(super) fn has_to_finish<const SHIPS: bool>(parts: u32) -> Arc<AtomicU32> {
    let (errand, done) = Parts::<SHIPS>::in_so_many(parts, None);
    // SAFETY: it's new, and it stays until its last part.
    unsafe { Loom::<SHIPS>::drain_list(|list| list.push_rest(errand)) };
    done
}

/// Tokens that anybody may take.
struct Few(u32);
impl State for Few {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "a few tokens";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0 > 0
    }
    fn take(&mut self, _: &(), _: &()) {
        self.0 -= 1
    }
}
/// The same with an order, so it has a place beside its line.
struct InOrder(u32);
impl State for InOrder {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "tokens in an order";
    const FIFO: bool = true;
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0 > 0
    }
    fn take(&mut self, _: &(), _: &()) {
        self.0 -= 1
    }
}
/// Another CPU always brings it.
struct Soon(bool);
impl State for Soon {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "something that comes soon";
    fn ready(&self, _: &(), _: &()) -> bool {
        self.0
    }
    fn take(&mut self, _: &(), _: &()) {}
}
impl Prompt for Soon {}
const FOREVER: Until = Until {
    deadline: None,
    accept: Alerts::NONE,
};
fn adds<const SHIPS: bool, H: Level>(tokens: &G<Few, SHIPS>, at: &mut At<'_, H>) {
    tokens.with(at, |few, _| few.0 += 1)
}
/// The first thread has two parts to finish, and waits for a token.
fn waits<const SHIPS: bool>(
    w: &World<SHIPS>,
    tokens: &G<Few, SHIPS>,
    until: Until,
) -> Result<(), Ended> {
    let done = has_to_finish::<SHIPS>(2);
    let mut got = None;
    let pauses = pauses_of(|| {
        got = Some(tokens.wait(&mut top(), &w.me(0), (), until));
        // If it had no reason to wait, it still has all of it.
        finishes::<_, Loom<SHIPS>>(&mut top());
    });
    assert_eq!(pauses, 2, "others have a turn after each part");
    assert_eq!(done.load(Relaxed), 2, "how many parts are done");
    got.expect("just now")
}
/// What it waits for comes between two parts. It has it at the end.
fn a_wake_between_two_parts<const SHIPS: bool>() {
    let (w, tokens) = (World::<SHIPS>::new(), gate(Few(0)));
    let t = go!([w, tokens] waits(&w, &tokens, FOREVER));
    adds(&tokens, &mut top());
    assert!(join(t).is_ok(), "nobody has killed it");
    let left = tokens.with(&mut top(), |few, _| few.0);
    assert_eq!(left, 0, "I4: a token was lost or made up")
}
/// It's killed between two parts, does the others, and then hears of it.
fn a_kill_between_two_parts<const SHIPS: bool>() {
    let (w, tokens) = (World::<SHIPS>::new(), gate(Few(0)));
    let t = go!([w, tokens] waits(&w, &tokens, FOREVER));
    w.kill(0);
    let ended = join(t).expect_err("nothing came");
    assert!(matches!(ended, Ended::Killed(_)), "{ended:?}")
}
fn its_time_is_over_between_two_parts<const SHIPS: bool>() {
    const SOON: Until = Until {
        deadline: Some(Ticks(5)),
        ..FOREVER
    };
    let (w, tokens) = (World::<SHIPS>::new(), gate(Few(0)));
    let t = go!([w, tokens] waits(&w, &tokens, SOON));
    w.tick();
    let ended = join(t).expect_err("nothing came");
    assert!(matches!(ended, Ended::TimedOut), "{ended:?}")
}
/// It lets something go in the middle of its wait's own work, so that the drain just before it sleeps does the first part. The others are its
/// too.
fn the_drain_leaves_a_rest<const SHIPS: bool>() {
    let (w, tokens) = (World::<SHIPS>::new(), gate(Few(0)));
    let t = go!([w, tokens] {
        let (errand, done) = Parts::<SHIPS>::in_so_many(3, None);
        // SAFETY: it's new, and it stays until its last part.
        unsafe { Loom::<SHIPS>::drain_list(|list| list.push(errand)) };
        let got = tokens.wait(&mut top(), &w.me(0), (), FOREVER);
        finishes::<_, Loom<SHIPS>>(&mut top());
        assert_eq!(done.load(Relaxed), 3, "how many parts are done");
        got
    });
    adds(&tokens, &mut top());
    assert!(join(t).is_ok(), "nobody has killed it")
}
/// Each of these is a wait with a sleep of its own.
#[derive(Clone, Copy)]
enum Stands {
    InLine,
    Rearming,
    AtTwoGates,
    BesideTheLine,
}
use Stands::*;
/// Only its own last part brings what it waits for. If it slept first, nobody would ever wake it.
fn a_sleeper_waits_for_its_own_rest<const SHIPS: bool>(stands: Stands) {
    let (w, tokens) = (World::<SHIPS>::new(), gate::<_, SHIPS>(Few(0)));
    let (others, line) = (gate::<_, SHIPS>(Few(0)), gate::<_, SHIPS>(InOrder(0)));
    let (its, its_line) = (tokens.clone(), line.clone());
    has_to_bring::<SHIPS>(move |at| {
        if let BesideTheLine = stands {
            its_line.with(at, |line, _| line.0 += 1)
        } else {
            adds(&its, at)
        }
    });
    let (at, me) = (&mut top(), &w.me(0));
    let got = match stands {
        InLine => tokens.wait(at, me, (), FOREVER).is_ok(),
        Rearming => {
            let ready = |_: &mut Few, _: &mut At<'_, _>| Ok::<_, Infallible>(());
            let Ok(got) = tokens
                .wait_with_rearm(at, me, FOREVER, ready, |_, ended| ControlFlow::Break(ended));
            got.is_ok()
        }
        AtTwoGates => {
            let first = pin!(Watch::new(&**others, me, ()));
            let second = pin!(Watch::new(&**tokens, me, ()));
            let set: [Pin<&dyn Watched<_>>; 2] = [first.as_ref(), second.as_ref()];
            matches!(wait_any(at, me, &set, FOREVER), Ok(1))
        }
        BesideTheLine => {
            line.wait_beside(at, me, ());
            true
        }
    };
    assert!(got, "nobody has killed it")
}
/// From now on this thread has three parts to finish, and this comes with the last one.
fn has_to_bring<const SHIPS: bool>(brings: impl FnOnce(&mut At<'_, Drain>) + 'static) {
    let (errand, _) = Parts::<SHIPS>::in_so_many(3, Some(Box::new(brings)));
    // SAFETY: it's new, and it stays until its last part.
    unsafe { Loom::<SHIPS>::drain_list(|list| list.push_rest(errand)) };
}
/// A short sleep finishes nothing: the thread takes its rest along. The next sleep is long, and only the last part of that rest ends it.
fn a_short_sleep_and_then_a_long_one<const SHIPS: bool>() {
    let (w, soon) = (World::<SHIPS>::new(), gate::<_, SHIPS>(Soon(false)));
    let tokens = gate::<_, SHIPS>(Few(0));
    let its = tokens.clone();
    has_to_bring::<SHIPS>(move |at| adds(&its, at));
    let t = go!([soon] soon.with(&mut top(), |soon, _| soon.0 = true));
    soon.wait_prompt(&mut top(), &w.me(0), ());
    let got = tokens.wait(&mut top(), &w.me(0), (), FOREVER);
    join(t);
    assert!(got.is_ok(), "nobody has killed it")
}
/// Its time is over, and what it waited for comes before it stands ready again. So it goes with that, and its word names no place any more. The
/// thread's next wait would put its own before one that has gone.
fn a_wake_before_it_rearms<const SHIPS: bool>(waits_again: bool) {
    const SOON: Until = Until {
        deadline: Some(Ticks(5)),
        ..FOREVER
    };
    let (w, tokens) = (World::<SHIPS>::new(), gate::<_, SHIPS>(Few(0)));
    let t = go!([w, tokens] {
        let me = w.me(0);
        let ready = |_: &mut Few, _: &mut At<'_, _>| Ok::<_, Infallible>(());
        let Ok(got) = tokens.wait_with_rearm(&mut top(), &me, SOON, ready, |at, _| {
            adds(&tokens, at);
            ControlFlow::Continue(None)
        });
        assert!(got.is_ok(), "it got a token");
        if waits_again {
            // Nothing is there for it, so it looks at what has been posted.
            w.kill(0);
            let again = tokens.wait(&mut top(), &me, (), FOREVER);
            assert!(matches!(again, Err(Ended::Killed(_))), "{again:?}")
        } else {
            assert!(me.word().last().is_none(), "its word still names a place that has gone")
        }
    });
    w.tick();
    join(t)
}
/// A drain leaves a rest where it is. The next sleep is long, and only the last part of that rest ends it.
fn a_drain_and_then_a_long_sleep<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let tokens = gate::<_, SHIPS>(Few(0));
    let its = tokens.clone();
    has_to_bring::<SHIPS>(move |at| adds(&its, at));
    // SAFETY: an errand gets a token that can't sleep.
    unsafe { Loom::<SHIPS>::drain_list(|list| list.run(&mut top().lend())) };
    let got = tokens.wait(&mut top(), &w.me(0), (), FOREVER);
    assert!(got.is_ok(), "nobody has killed it")
}
/// From now on this thread has one part to finish, and that does this.
fn first_comes<const SHIPS: bool>(does: impl FnOnce(&mut At<'_, Drain>) + 'static) {
    let (first, _) = Parts::<SHIPS>::in_so_many(1, Some(Box::new(does)));
    // SAFETY: it's new, and it stays until its last part.
    unsafe { Loom::<SHIPS>::drain_list(|list| list.push_rest(first)) };
}
/// How a wait is over, before its thread has done all its parts.
#[derive(Clone, Copy)]
enum Over {
    Granted,
    Killed,
}
/// The first part of all ends the wait that the thread stands in already. If it has what it wants, it goes on with its call, and does the
/// others after that. If it's killed, it has nothing else to do, and does them first.
fn its_wait_is_over_after_a_part<const SHIPS: bool>(over: Over) {
    let (w, tokens) = (World::<SHIPS>::new(), gate::<_, SHIPS>(Few(0)));
    let (its, its_world) = (tokens.clone(), w.clone());
    first_comes::<SHIPS>(move |at| match over {
        Over::Granted => adds(&its, at),
        Over::Killed => its_world.kill(0),
    });
    let done = has_to_finish::<SHIPS>(3);
    let got = tokens.wait(&mut top(), &w.me(0), (), FOREVER);
    let by_then = done.load(Relaxed);
    match over {
        Over::Granted => assert_eq!(
            (got.is_ok(), by_then),
            (true, 0),
            "it goes on with its call"
        ),
        Over::Killed => assert_eq!(
            (got.is_ok(), by_then),
            (false, 3),
            "a killed one does them all"
        ),
    }
    finishes::<_, Loom<SHIPS>>(&mut top());
    assert_eq!(done.load(Relaxed), 3, "how many parts are done")
}
/// The first part ends the wait, and somebody kills the thread at any moment. If it has gone on with its call by then, the kill changes nothing for
/// what it has left: that comes at the call's end.
fn a_kill_comes_behind_a_grant<const SHIPS: bool>() {
    let (w, tokens) = (World::<SHIPS>::new(), gate::<_, SHIPS>(Few(0)));
    let its = tokens.clone();
    first_comes::<SHIPS>(move |at| adds(&its, at));
    let done = has_to_finish::<SHIPS>(2);
    let killer = go!([w] w.kill(0));
    let got = tokens.wait(&mut top(), &w.me(0), (), FOREVER);
    finishes::<_, Loom<SHIPS>>(&mut top());
    join(killer);
    assert_eq!(done.load(Relaxed), 2, "how many parts are done");
    let left = tokens.with(&mut top(), |few, _| few.0);
    assert_eq!(
        left,
        u32::from(got.is_err()),
        "I4: a token was lost or made up"
    )
}
/// **Not a rule of the kernel, but a question to this model:** does it try the order in which so many of a thread's three parts are done as another CPU
/// makes its only step? With all of them, that CPU has stood still while the thread went from one part to the next. So a pause may let others go first, and
/// never has to. With fewer, it came in at a pause.
fn looks_once_beside_three_parts<const SHIPS: bool>(so_many: u32) {
    // Loom's own, or it wouldn't know that the two meet here.
    let done = Arc::new(loom::sync::atomic::AtomicU32::new(0));
    for _ in 0..3 {
        let its = done.clone();
        let (errand, _) = Parts::<SHIPS>::in_so_many(
            1,
            Some(Box::new(move |_| {
                its.fetch_add(1, Relaxed);
            })),
        );
        // SAFETY: it's new, and it stays until its last part.
        unsafe { Loom::<SHIPS>::drain_list(|list| list.push_rest(errand)) }
    }
    let other = go!([done] {
        // Not a plain load: that may also show an older count, whenever it comes.
        let done = done.fetch_add(0, Relaxed);
        assert!(done != so_many, "parts were done as this CPU looked: {done}")
    });
    finishes::<_, Loom<SHIPS>>(&mut top());
    join(other)
}
