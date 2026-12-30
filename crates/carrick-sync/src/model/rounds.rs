//! Everybody who waits only looks, and a change goes over them in portions. Here a portion is one place, so anything may happen after each.
use super::{
    platform::*,
    scenarios,
    threads::{FOREVER, Tokens, add},
};
use crate::*;
use core::pin::{Pin, pin};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering::SeqCst},
};

scenarios! {
    a_change_reaches_all = a_change_reaches_all(), Some(4);
    one_comes_between_two_portions = one_comes_between_two_portions(), None;
    one_is_killed_between_two_portions = one_is_killed_between_two_portions(), Some(3);
    an_object_goes_between_two_portions = an_object_goes_between_two_portions(), None;
    what_came_goes_again = what_came_goes_again(), None;
    a_newer_change_takes_over = a_newer_change_takes_over(), Some(3);
    a_newer_change_comes_after_a_grant = a_newer_change_comes_after_a_grant(), None;
    two_changes_and_an_object = two_changes_and_an_object(), None;
    whoever_changes_waits_for_one_it_wakes = whoever_changes_waits_for_one_it_wakes(), None;
    one_with_two_watches = one_with_two_watches(), Some(4);
    something_to_take_comes_between_two_portions = something_to_take_comes_between_two_portions(), Some(3);
    two_rounds_with_different_news = two_rounds_with_different_news(), Some(3);
}

/// Two things that may be there. Whoever looks takes neither.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Sign {
    bytes: bool,
    room: bool,
}
#[derive(Clone, Copy, Debug)]
enum Want {
    Bytes,
    Room,
    /// It never comes, so whoever wants it is looked at each time.
    Nothing,
}
impl State for Sign {
    type Shared = Rounds;
    type Want = Want;
    type Got = Sign;
    const NAME: &'static str = "a sign";
    fn ready(&self, _: &Rounds, want: &Want) -> bool {
        match want {
            Want::Bytes => self.bytes,
            Want::Room => self.room,
            Want::Nothing => false,
        }
    }
    fn take(&mut self, _: &Rounds, _: &Want) -> Sign {
        *self
    }
}
impl InRounds for Sign {
    const A_PORTION: usize = 1;
}
impl OnlyLooks for Sign {}
/// Tokens that somebody takes, and signs that nobody takes. Whoever sleeps hears of a token in the hold that brings it, and goes by that alone, so
/// that many may sleep there. A sign goes over them in a round, and stays.
#[derive(Default)]
struct Both {
    sign: Sign,
    /// Only for one hold.
    token_comes: bool,
}
impl State for Both {
    type Shared = AlsoInRounds;
    /// `None` is for a token.
    type Want = Option<Want>;
    type Got = ();
    const NAME: &'static str = "a sign or a token";
    fn ready(&self, _: &AlsoInRounds, want: &Option<Want>) -> bool {
        match want {
            _ if self.token_comes => want.is_none(),
            Some(sign) => self.sign.ready(&Rounds::default(), sign),
            None => false,
        }
    }
    fn is_over(&self) -> bool {
        !self.token_comes
    }
    fn take(&mut self, _: &AlsoInRounds, want: &Option<Want>) {
        if want.is_none() {
            self.token_comes = false
        }
    }
}
impl InRounds for Both {
    const A_PORTION: usize = 1;
}
type Signs<const SHIPS: bool> = G<Sign, SHIPS>;

fn changes<const SHIPS: bool>(sign: &Signs<SHIPS>, f: impl FnOnce(&mut Sign)) {
    let round = sign.changes(&mut top(), f);
    sign.goes_on(&mut top(), round)
}
fn bytes_come<const SHIPS: bool>(sign: &Signs<SHIPS>) {
    changes(sign, |it| it.bytes = true)
}
fn room_comes<const SHIPS: bool>(sign: &Signs<SHIPS>) {
    changes(sign, |it| it.room = true)
}
fn waits<const SHIPS: bool>(
    w: &World<SHIPS>,
    i: usize,
    sign: &Signs<SHIPS>,
    want: Want,
) -> Result<Sign, Ended> {
    sign.wait(&mut top(), &w.me(i), want, FOREVER)
}

/// An object that waits here, and counts what it hears.
struct Looker<const SHIPS: bool> {
    node: Node<Sign, ObjectL, Loom<SHIPS>>,
    heard: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Observer<Sign> for Looker<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, _: Sign) {
        this.heard.fetch_add(1, SeqCst);
    }
}
impl<const SHIPS: bool> Looker<SHIPS> {
    fn at(sign: &Signs<SHIPS>, want: Want) -> (Ref<Self>, Arc<AtomicU32>) {
        let heard = Arc::new(AtomicU32::new(0));
        let looker = Ref::new(Looker {
            node: Node::new(),
            heard: heard.clone(),
        });
        sign.enrol(&mut top(), &looker, |it: &Self| &it.node, want);
        (looker, heard)
    }
    fn leaves(&self, sign: &Signs<SHIPS>) -> bool {
        sign.withdraw(&mut top(), &self.node).is_some()
    }
}

/// Two threads wait for the same, and it comes once. The second one is behind the first portion.
fn a_change_reaches_all<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Bytes));
    let two = go!([w, sign] waits(&w, 1, &sign, Want::Bytes));
    bytes_come(&sign);
    for it in [one, two] {
        assert!(join(it).expect("nobody has killed it").bytes)
    }
}
/// An object stands in front for something that doesn't come. A thread joins at any moment of the change.
fn one_comes_between_two_portions<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let (never, heard) = Looker::at(&sign, Want::Nothing);
    let (other, its) = Looker::at(&sign, Want::Bytes);
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Bytes));
    bytes_come(&sign);
    assert!(join(one).expect("nobody has killed it").bytes);
    drain();
    assert!(!never.leaves(&sign) && !other.leaves(&sign));
    assert_eq!(
        (heard.load(SeqCst), its.load(SeqCst)),
        (0, 1),
        "who heard of it"
    )
}
/// The first one is killed at any moment of the change, and the other one hears of the change all the same.
fn one_is_killed_between_two_portions<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Room));
    let two = go!([w, sign] waits(&w, 1, &sign, Want::Bytes));
    let kills = go!([w] w.kill(0));
    bytes_come(&sign);
    assert!(join(two).expect("nobody has killed it").bytes);
    assert!(matches!(join(one), Err(Ended::Killed(_))));
    join(kills)
}
/// The object in front leaves at any moment of the change. The one behind it is reached.
fn an_object_goes_between_two_portions<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let (first, _) = Looker::at(&sign, Want::Nothing);
    let (second, _) = Looker::at(&sign, Want::Nothing);
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Bytes));
    let goes = go!([sign] {
        assert!(!first.leaves(&sign), "it never comes");
        drop(first);
        drain()
    });
    bytes_come(&sign);
    assert!(join(one).expect("nobody has killed it").bytes);
    join(goes);
    assert!(!second.leaves(&sign), "it never comes")
}
/// Bytes come, and somebody takes them. Whoever hasn't been looked at by then sleeps on, until bytes come again. Nobody is told of what isn't
/// there.
fn what_came_goes_again<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let (never, _) = Looker::at(&sign, Want::Nothing);
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Bytes));
    let takes = go!([sign] changes(&sign, |it| it.bytes = false));
    bytes_come(&sign);
    join(takes);
    bytes_come(&sign);
    assert!(
        join(one).expect("nobody has killed it").bytes,
        "it was told of nothing"
    );
    assert!(!never.leaves(&sign), "it never comes")
}
/// Two change different things at any moment of each other. Each of the two who wait hears of its own.
fn a_newer_change_takes_over<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Bytes));
    let two = go!([w, sign] waits(&w, 1, &sign, Want::Room));
    let other = go!([sign] room_comes(&sign));
    bytes_come(&sign);
    assert!(join(one).expect("nobody has killed it").bytes);
    assert!(join(two).expect("nobody has killed it").room);
    join(other)
}
/// The first one has been told of the bytes, and hasn't run yet. A newer change takes them away. It keeps what it has heard.
fn a_newer_change_comes_after_a_grant<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let (looker, heard) = Looker::at(&sign, Want::Bytes);
    let one = go!([w, sign] waits(&w, 0, &sign, Want::Bytes));
    bytes_come(&sign);
    changes(&sign, |it| it.bytes = false);
    // It has been out of the queue since the first change, and runs only now.
    drain();
    let came = heard.load(SeqCst);
    // The thread may come only now, and then there is nothing for it.
    bytes_come(&sign);
    assert!(join(one).expect("nobody has killed it").bytes);
    assert_eq!(came, 1, "how often the object was told");
    drain();
    assert_eq!(
        heard.load(SeqCst),
        1,
        "how often the object was told in the end"
    );
    drop(looker)
}
/// Objects only, and two changes on two CPUs. Whichever is the newer one, all are looked at.
fn two_changes_and_an_object<const SHIPS: bool>() {
    let sign = gate::<_, SHIPS>(Sign::default());
    let wants = [Want::Nothing, Want::Bytes, Want::Room, Want::Bytes];
    let all = wants.map(|want| Looker::at(&sign, want));
    let other = go!([sign] {
        room_comes(&sign);
        drain()
    });
    bytes_come(&sign);
    drain();
    join(other);
    let heard = all.each_ref().map(|(_, heard)| heard.load(SeqCst));
    assert_eq!(heard, [0, 1, 1, 1], "how often each was told");
    let left = all.each_ref().map(|(it, _)| it.leaves(&sign));
    assert_eq!(left, [false; 4], "who left with something")
}
/// Whoever makes the change sleeps right after it, for something that only one brings whom it wakes. That one stands at the back.
fn whoever_changes_waits_for_one_it_wakes<const SHIPS: bool>() {
    let (w, sign) = (World::<SHIPS>::new(), gate(Sign::default()));
    let tokens = gate(Tokens::<false>(0));
    let all = [Want::Nothing; 2].map(|want| Looker::at(&sign, want));
    let one = go!([w, sign, tokens] {
        let got = waits(&w, 0, &sign, Want::Bytes);
        add(&tokens);
        got
    });
    bytes_come(&sign);
    let got = tokens.wait(&mut top(), &w.me(1), 1, FOREVER);
    assert_eq!(got.expect("nobody has killed it"), 1);
    assert!(join(one).expect("nobody has killed it").bytes);
    for (it, _) in all {
        assert!(!it.leaves(&sign), "it never comes")
    }
}
/// It waits at two such gates, and both change. It leaves the other one while that goes on.
fn one_with_two_watches<const SHIPS: bool>() {
    let w = World::<SHIPS>::new();
    let [here, there] = [(); 2].map(|()| gate::<_, SHIPS>(Sign::default()));
    let (behind, heard) = Looker::at(&there, Want::Bytes);
    let one = go!([w, here, there] {
        let me = w.me(0);
        let first = pin!(Watch::new(&here, &me, Want::Bytes));
        let second = pin!(Watch::new(&there, &me, Want::Bytes));
        let set: [Pin<&dyn Watched<_>>; 2] = [first.as_ref(), second.as_ref()];
        wait_any(&mut top(), &me, &set, FOREVER).expect("nobody has killed it")
    });
    let other = go!([there] {
        bytes_come(&there);
        drain()
    });
    bytes_come(&here);
    assert!(join(one) < 2);
    join(other);
    assert_eq!(
        heard.load(SeqCst),
        1,
        "how often the one beside it was told"
    );
    drop(behind)
}
/// A sign goes over all who sleep, one in each hold. This begins it, and goes on until its end.
fn a_sign_comes<const SHIPS: bool>(both: &G<Both, SHIPS>, f: impl FnOnce(&mut Sign)) {
    let ((), mut round) = both.begins_a_round(&mut top(), |both| f(&mut both.sign));
    while !round.is_over() {
        round = both.a_portion(&mut top(), round)
    }
}
/// Two sleep for a sign, and one for a token. The token comes at any moment of the sign's round, and all three hear of what they wait for.
fn something_to_take_comes_between_two_portions<const SHIPS: bool>() {
    let (w, both) = (World::<SHIPS>::new(), gate(Both::default()));
    let sleeps = |i: usize, want: Option<Want>| go!([w, both] both.wait(&mut top(), &w.me(i), want, FOREVER));
    let two = [sleeps(0, Some(Want::Bytes)), sleeps(1, Some(Want::Bytes))];
    let (token, has_come) = TakesAToken::at(&both);
    let other = go!([both] {
        both.pulse(&mut top(), |both| both.token_comes = true, |both| both.token_comes = false);
        drain()
    });
    a_sign_comes(&both, |sign| sign.bytes = true);
    for one in two {
        assert!(join(one).is_ok(), "nobody has killed it")
    }
    join(other);
    assert!(both.withdraw(&mut top(), &token.node).is_none());
    assert_eq!(has_come.load(SeqCst), 1, "who got the token")
}
/// Two signs come at any moment of each other. Whoever hasn't been looked at for the first one yet hears of it from the second one's round.
fn two_rounds_with_different_news<const SHIPS: bool>() {
    let (w, both) = (World::<SHIPS>::new(), gate(Both::default()));
    let one = go!([w, both] both.wait(&mut top(), &w.me(0), Some(Want::Bytes), FOREVER));
    let two = go!([w, both] both.wait(&mut top(), &w.me(1), Some(Want::Room), FOREVER));
    let other = go!([both] a_sign_comes(&both, |sign| sign.room = true));
    a_sign_comes(&both, |sign| sign.bytes = true);
    for one in [one, two] {
        assert!(join(one).is_ok(), "nobody has killed it")
    }
    join(other)
}
/// It waits for a token, and counts what it gets.
struct TakesAToken<const SHIPS: bool> {
    node: Node<Both, ObjectL, Loom<SHIPS>>,
    got: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Observer<Both> for TakesAToken<SHIPS> {
    type Ref = Ref<Self>;
    fn granted(this: &Ref<Self>, _: &mut At<'_, Drain>, (): ()) {
        this.got.fetch_add(1, SeqCst);
    }
}
impl<const SHIPS: bool> TakesAToken<SHIPS> {
    fn at(both: &G<Both, SHIPS>) -> (Ref<Self>, Arc<AtomicU32>) {
        let got = Arc::new(AtomicU32::new(0));
        let it = Ref::new(TakesAToken {
            node: Node::new(),
            got: got.clone(),
        });
        both.enrol(&mut top(), &it, |it: &Self| &it.node, None);
        (it, got)
    }
}
