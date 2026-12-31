//! More times are due at a CPU's clock than one hold lets go: there is a rest. Here a hold lets one go. What a CPU does then is the real
//! `ThisCpu::catch_up`, and so is `ThisCpu::rests`, which a CPU asks that has nobody to run.
//!
//! **What it can't see:** how long a portion takes. The counter goes on only when a scenario says so, and a pause is one tick.
use super::{
    machine::{beside, catches_up, it_is, join_all, start, the_alarm_rings},
    platform::{Loom, Ref, top, whole},
};
use crate::{ThisCpu, drain_here};
use carrick_sync::{At, Clock, Drain, Node, Owed, Ticks, Timed, TimerL};
use std::sync::{
    Arc,
    atomic::{AtomicU32, Ordering::SeqCst},
};

scenarios! {
    a_cpu_with_nobody_to_run_goes_on = || nobody_to_run::<SHIPS>(false), None, None;
    one_leaves_a_rest_from_another_cpu = || nobody_to_run::<SHIPS>(true), None, None;
    a_program_runs_between_two_portions = a_program_runs::<SHIPS>, None, None;
    a_program_sets_a_due_time_again_and_again = again_and_again::<SHIPS>, None, None;
    one_with_a_later_time_waits_behind_a_rest = a_later_one::<SHIPS>, None, None;
}

/// It counts how often its time has come.
struct Bell<const SHIPS: bool> {
    node: Node<Clock, TimerL, Loom<SHIPS>>,
    rung: Arc<AtomicU32>,
}
impl<const SHIPS: bool> Timed for Bell<SHIPS> {
    type P = Loom<SHIPS>;
    type Ref = Ref<Self>;
    fn owed(&self) -> Option<&Owed<Self::P>> {
        None
    }
    fn time_is_over(this: &Ref<Self>, _: &mut At<'_, Drain>, _: Ticks) {
        this.rung.fetch_add(1, SeqCst);
    }
}
type Its<const SHIPS: bool> = Ref<Bell<SHIPS>>;
impl<const SHIPS: bool> Bell<SHIPS> {
    fn new() -> Its<SHIPS> {
        Ref::new(Bell {
            node: Node::new(),
            rung: Arc::default(),
        })
    }
    /// At this CPU's clock.
    fn rings_at(this: &Its<SHIPS>, when: u64) {
        let clock = ThisCpu::<Loom<SHIPS>>::mine().clock();
        clock.enrol_timer(&mut top(), this, |bell: &Self| &bell.node, Ticks(when))
    }
    /// All of them are due at 5, and it's 5.
    fn due<const N: usize>() -> [Its<SHIPS>; N] {
        let all = [(); N].map(|()| Self::new());
        all.iter().for_each(|bell| Self::rings_at(bell, 5));
        it_is(Ticks(5));
        all
    }
}
fn rung<const SHIPS: bool, const N: usize>(all: &[Its<SHIPS>; N]) -> [u32; N] {
    each(all, |bell| bell.rung.load(SeqCst))
}
fn each<T, R: Default + Copy, const N: usize>(all: &[T; N], f: impl Fn(&T) -> R) -> [R; N] {
    let mut its = [R::default(); N];
    its.iter_mut().zip(all).for_each(|(its, one)| *its = f(one));
    its
}

/// This CPU looks at what others want and at its clock. A model has its errands in a list that `catch_up` doesn't see, so they run here.
fn looks<const SHIPS: bool>() {
    catches_up::<SHIPS>();
    drain_here::<Loom<SHIPS>>(&mut top().lend())
}
/// What the scheduler's loop does if it finds no thread, until it would sleep. Three are due. Another CPU may take one of them back meanwhile.
fn nobody_to_run<const SHIPS: bool>(one_leaves: bool) {
    start::<SHIPS>(|_, _| Ok(()));
    let all = Bell::<SHIPS>::due::<3>();
    let took_it_back = Arc::new(AtomicU32::new(0));
    if one_leaves {
        let (clock, second) = (ThisCpu::<Loom<SHIPS>>::mine().clock(), all[1].clone());
        let took_it_back = Arc::clone(&took_it_back);
        beside::<SHIPS>(move || {
            if clock.withdraw(&mut top(), &second.node).is_some() {
                took_it_back.store(1, SeqCst)
            }
        })
    }
    loop {
        looks::<SHIPS>();
        if !ThisCpu::<Loom<SHIPS>>::mine().rests() {
            break;
        }
    }
    join_all::<SHIPS>();
    let rung = rung(&all);
    if one_leaves {
        let twice = rung[1] + took_it_back.load(SeqCst);
        assert!(twice <= 1, "one that left has rung too");
        assert_eq!(
            [rung[0], rung[2]],
            [1; 2],
            "this CPU sleeps, and one is due"
        )
    } else {
        assert_eq!(rung, [1; 3], "this CPU sleeps, and one is due")
    }
}
/// A program has the CPU. Between two portions it has a tick for itself, however often the CPU looks at its clock then. Somebody comes who is due
/// already, and that one goes alone.
fn a_program_runs<const SHIPS: bool>() {
    start::<SHIPS>(|_, _| Ok(()));
    let all = Bell::<SHIPS>::due::<3>();
    let late = Bell::<SHIPS>::new();
    let look = looks::<SHIPS>;
    look();
    assert_eq!(rung(&all), [1, 0, 0], "what is due first goes first");
    look();
    assert_eq!(rung(&all), [1, 0, 0], "the program has time for itself");
    Bell::rings_at(&late, 5);
    look();
    assert_eq!(rung(&all), [1, 0, 0], "one that comes goes alone");
    assert_eq!(rung(&[late]), [1], "one that is due goes as it comes");
    for (then, so_far) in [(6, [1, 1, 0]), (7, [1; 3])] {
        let rang = the_alarm_rings();
        assert_eq!(
            rang,
            Some(Ticks(then)),
            "when the CPU goes on with the rest"
        );
        look();
        assert_eq!(rung(&all), so_far, "who has gone by {then}")
    }
    let rests = ThisCpu::<Loom<SHIPS>>::mine().rests();
    assert!(!rests, "a rest of nobody")
}
/// A program sets its timer to a time that is over, whenever it has the CPU. Whoever stands in the rest hears no later for that.
fn again_and_again<const SHIPS: bool>() {
    start::<SHIPS>(|_, _| Ok(()));
    let all = Bell::<SHIPS>::due::<2>();
    let its = [Bell::<SHIPS>::new()];
    looks::<SHIPS>();
    for n in 1..=3 {
        Bell::rings_at(&its[0], 5);
        looks::<SHIPS>();
        assert_eq!(rung(&its), [n], "it goes as it comes")
    }
    let _ = the_alarm_rings();
    Bell::rings_at(&its[0], 5);
    looks::<SHIPS>();
    assert_eq!(rung(&all), [1; 2], "the next portion is somebody else's")
}
/// Two are due, and a third one's time is still to come. Once the rest has gone, the alarm is set to that.
fn a_later_one<const SHIPS: bool>() {
    start::<SHIPS>(|_, _| Ok(()));
    let all = Bell::<SHIPS>::due::<2>();
    let later = [Bell::<SHIPS>::new()];
    Bell::rings_at(&later[0], 50);
    looks::<SHIPS>();
    assert_eq!(the_alarm_rings(), Some(Ticks(6)), "when the rest goes on");
    looks::<SHIPS>();
    assert_eq!((rung(&all), rung(&later)), ([1; 2], [0]));
    let rang = the_alarm_rings();
    assert_eq!(
        rang,
        Some(Ticks(50)),
        "who waits behind a rest is forgotten"
    );
    looks::<SHIPS>();
    assert_eq!(rung(&later), [1])
}
