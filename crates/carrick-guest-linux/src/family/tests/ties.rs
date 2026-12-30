//! What ties a group to its session, and what is heard once nothing does. The first process is in another session than all others, and gets the
//! children that they leave behind.
use super::*;
use core::sync::atomic::{AtomicU32, Ordering};

const TERMINALS: [Signal; 3] = [Signal::SIGTSTP, Signal::SIGTTIN, Signal::SIGTTOU];
type One = Ref<Member<Fake>>;

/// Everybody who was here, for the end.
struct World<'w> {
    first: &'w One,
    all: Vec<One>,
    gone: Vec<Pid>,
}
impl World<'_> {
    /// A child of the first process that leads a session of its own.
    fn begins<'w>(at: &mut At<'_, Top>, first: &'w One) -> (World<'w>, One) {
        first.signals.holds_back(at, Signal::SIGCHLD);
        let mut world = World { first, all: Vec::new(), gone: Vec::new() };
        let leader = world.child(at, first);
        leader.begins_a_session(at).expect("it leads no group yet");
        (world, leader)
    }
    /// In its parent's group. It holds SIGHUP back, so that it doesn't end of it.
    fn child(&mut self, at: &mut At<'_, Top>, parent: &One) -> One {
        let child = has_a_child(at, parent);
        has_a_process(at, &child);
        child.signals.holds_back(at, Signal::SIGHUP);
        self.all.push(child.clone());
        child
    }
    /// In this group, or in one of its own.
    fn child_in(&mut self, at: &mut At<'_, Top>, parent: &One, group: Option<&One>) -> One {
        let child = self.child(at, parent);
        moves(at, parent, &child, group);
        child
    }
    /// A member of this group whose own parent has gone. So it ties the group no more than the one who has made it.
    fn orphan_in(&mut self, at: &mut At<'_, Top>, leader: &One, group: &One) -> One {
        let parent = self.child_in(at, leader, Some(group));
        let orphan = self.child(at, &parent);
        self.ends(at, &parent);
        orphan
    }
    fn ends(&mut self, at: &mut At<'_, Top>, who: &One) {
        goes(who, &mut at.lend(), end_of(who.pid));
        self.all.retain(|one| one.pid != who.pid);
        self.gone.push(who.pid)
    }
    /// All of them end, the youngest first. So each still has its parent then, or the first process.
    fn ends_all(mut self, at: &mut At<'_, Top>) {
        while let Some(one) = self.all.pop() {
            self.ends(at, &one)
        }
        for pid in self.gone {
            self.first.forgets(at, pid)
        }
    }
}
fn moves(at: &mut At<'_, Top>, parent: &One, child: &One, group: Option<&One>) {
    let to = ToGroup {
        who: Some(Tid::first_of(child.pid)),
        group: Some(Group::made_by(group.unwrap_or(child).pid)),
    };
    assert_eq!(parent.moves(at, to), Ok(()), "a parent may do that")
}
fn has_to_stand(at: &mut At<'_, Top>, who: &One) -> bool {
    (who.family.known).with(at, |_, at| who.signals.has_to_stand_still(at))
}
/// Whether the signal makes it stand.
fn stops_by(at: &mut At<'_, Top>, who: &One, signal: Signal) -> bool {
    assert_eq!(
        who.send_to(at, Whom::One(who.pid), Some(signal), signal::To::Process),
        Ok(true)
    );
    who.begins_to_stop(at, Nth::FIRST);
    let next = (who.family.known).with(at, |_, at| who.signals.next_stop(at, Nth::FIRST));
    assert_eq!(next, None, "it still waits");
    has_to_stand(at, who)
}
fn goes_on(at: &mut At<'_, Top>, who: &One) {
    let whom = Whom::One(who.pid);
    let sent = who.send_to(at, whom, Some(Signal::SIGCONT), signal::To::Process);
    assert_eq!(sent, Ok(true));
}
/// What it has got: SIGHUP, and whether it still has to stand.
fn hears(at: &mut At<'_, Top>, who: &One) -> (Option<Sender>, bool) {
    let hangs_up = who.signals.came_from(at, Signal::SIGHUP);
    (hangs_up, has_to_stand(at, who))
}
const LET_GO: (Option<Sender>, bool) = (Some(Sender::TheKernel), false);

/// The three signals of a terminal stop nobody in an orphaned group, and SIGSTOP does. With a tie, all four do.
#[test]
fn only_sigstop_stops_an_orphaned_group() {
    alone("family::tests::ties::only_sigstop_stops_an_orphaned_group", || {
        first_process(|at, first| {
            let (mut world, leader) = World::begins(at, first);
            let child = world.child(at, &leader);
            for signal in TERMINALS {
                assert!(!stops_by(at, &child, signal), "{signal:?} in an orphaned group");
            }
            assert!(stops_by(at, &child, Signal::SIGSTOP));
            goes_on(at, &child);
            moves(at, &leader, &child, None);
            for signal in TERMINALS {
                assert!(stops_by(at, &child, signal), "{signal:?} beside a tie");
                goes_on(at, &child)
            }
            world.ends_all(at)
        })
    })
}
/// The tie has ended, and nobody has waited for it yet. It ties nobody any more *(record: `orphaned_ties`)*.
#[test]
fn the_dead_tie_nobody() {
    alone("family::tests::ties::the_dead_tie_nobody", || {
        first_process(|at, first| {
            let (mut world, leader) = World::begins(at, first);
            let tie = world.child_in(at, &leader, None);
            let member = world.orphan_in(at, &leader, &tie);
            assert!(stops_by(at, &member, Signal::SIGTSTP), "there is a tie");
            goes_on(at, &member);
            world.ends(at, &tie);
            assert!(!stops_by(at, &member, Signal::SIGTSTP), "the tie has ended");
            world.ends_all(at)
        })
    })
}
/// A member stands, and its group's last tie ends. All of the group hear SIGHUP and SIGCONT, from nobody: those who stand and those who don't.
#[test]
fn the_last_tie_lets_all_go_on() {
    alone("family::tests::ties::the_last_tie_lets_all_go_on", || {
        first_process_of_each(5, |what, at, first| {
            let (mut world, leader) = World::begins(at, first);
            let (tie, stands, other) = match what {
                // The tie is in the group itself, and has two children there.
                0 => {
                    let tie = world.child_in(at, &leader, None);
                    let [one, other] = [(); 2].map(|()| world.child(at, &tie));
                    (tie, one, other)
                }
                // It's there, and has no child at all.
                1 => {
                    let tie = world.child_in(at, &leader, None);
                    let [one, other] = [(); 2].map(|()| world.orphan_in(at, &leader, &tie));
                    (tie, one, other)
                }
                // It's in another group of the session, and all of these are its children.
                2 | 3 => {
                    let tie = world.child(at, &leader);
                    let one = world.child_in(at, &tie, None);
                    let other = world.child_in(at, &tie, Some(&one));
                    (tie, one, other)
                }
                // The one that stands comes into its group only then.
                _ => {
                    let tie = world.child(at, &leader);
                    let other = world.child_in(at, &tie, None);
                    let one = world.child(at, &tie);
                    (tie, one, other)
                }
            };
            stands_by(at, first, &stands, Signal::SIGSTOP);
            if what == 3 {
                // The one that has made the group stands, or somebody else in it does.
                goes_on(at, &stands);
                stands_by(at, first, &other, Signal::SIGSTOP)
            }
            if what == 4 {
                moves(at, &tie, &stands, Some(&other))
            }
            world.ends(at, &tie);
            for (one, who) in [(&stands, "first"), (&other, "other")] {
                assert_eq!(hears(at, one), LET_GO, "what the {who} one hears, by way {what}")
            }
            world.ends_all(at)
        })
    })
}
/// Nothing is heard if nobody stands any more, if there is another tie, if the new parent is one, or if the tie only moves away.
#[test]
fn a_group_hears_nothing_without_need() {
    alone("family::tests::ties::a_group_hears_nothing_without_need", || {
        first_process_of_each(4, |what, at, first| {
            let (mut world, leader) = World::begins(at, first);
            let tie = world.child(at, &leader);
            let member = world.child_in(at, &tie, None);
            stands_by(at, first, &member, Signal::SIGSTOP);
            match what {
                0 => goes_on(at, &member),
                1 => drop(world.child_in(at, &leader, Some(&member))),
                2 => leader.gets_orphans(at, Orphans::ComeHere),
                _ => drop(tie.begins_a_session(at).expect("it leads no group")),
            }
            world.ends(at, &tie);
            let stands = what != 0;
            assert_eq!(hears(at, &member), (None, stands), "what the member hears, by way {what}");
            world.ends_all(at)
        })
    })
}
/// More processes than one hold looks at. The first look finds no tie. Then the only one goes from somebody who is still ahead to somebody who has been
/// looked at. The group has always had one, so the signal stops the process.
#[test]
fn a_tie_that_moves_is_found() {
    alone("family::tests::ties::a_tie_that_moves_is_found", || {
        first_process(|at, first| {
            let (mut world, leader) = World::begins(at, first);
            let maker = world.child_in(at, &leader, None);
            let member = world.orphan_in(at, &leader, &maker);
            let early = world.child(at, &leader);
            for _ in 0..70 {
                world.child(at, &leader);
            }
            let late = world.child_in(at, &leader, Some(&maker));
            world.ends(at, &maker);
            let sent = Some(Signal::SIGTSTP);
            assert_eq!(member.send_to(at, Whom::One(member.pid), sent, signal::To::Process), Ok(true));
            let mut look = None;
            let mut hold = |at: &mut At<'_, Top>| {
                (member.family.known).with(at, |known, at| {
                    let stops = member.stops_in_this_hold(known, at, Nth::FIRST, &mut look);
                    matches!(stops, crate::family::ties::Stops::LooksOn)
                })
            };
            assert!(hold(at), "one hold looks at them all");
            moves(at, &leader, &early, Some(&maker));
            moves(at, &leader, &late, Some(&leader));
            while hold(at) {}
            assert!(has_to_stand(at, &member), "the group has always had a tie");
            world.ends_all(at)
        })
    })
}
/// The last tie of a group is just leaving. It has looked at one member, which didn't stand then. Now that one has a signal to stop. If it still saw the
/// tie, it would stand, and nobody would make it go on.
#[test]
fn whoever_leaves_is_no_tie() {
    alone("family::tests::ties::whoever_leaves_is_no_tie", || {
        first_process(|at, first| {
            let (mut world, leader) = World::begins(at, first);
            let tie = world.child_in(at, &leader, None);
            let member = world.orphan_in(at, &leader, &tie);
            // So the tie doesn't leave in one hold.
            stands_by(at, first, &member, Signal::SIGSTOP);
            goes_on(at, &member);
            for _ in 0..70 {
                world.child(at, &leader);
            }
            for _ in 0..2 {
                assert!(!tie.leaves(&mut at.lend(), end_of(tie.pid)), "it's gone already");
            }
            assert!(!stops_by(at, &member, Signal::SIGTSTP), "its tie is leaving");
            world.ends(at, &tie);
            assert_eq!(hears(at, &member), (None, false), "nobody stood");
            world.ends_all(at)
        })
    })
}
/// Many stand, and all of them hear of it. No hold takes long, neither the looks nor the signals.
#[test]
fn a_big_group_is_let_go_in_short_holds() {
    alone("family::tests::ties::a_big_group_is_let_go_in_short_holds", || {
        first_process(|at, first| {
            const MANY: usize = if cfg!(miri) { 10 } else { 300 };
            let (mut world, leader) = World::begins(at, first);
            let tie = world.child(at, &leader);
            let maker = world.child_in(at, &tie, None);
            let mut all: Vec<_> = (1..MANY).map(|_| world.child(at, &maker)).collect();
            all.push(maker);
            for one in &all {
                stands_by(at, first, one, Signal::SIGSTOP)
            }
            let ((), steps) = Fake::longest_hold(|| world.ends(at, &tie));
            for one in &all {
                assert_eq!(hears(at, one), LET_GO, "each of them")
            }
            assert!(steps <= STEPS_IN_ONE_HOLD.into(), "one hold had {steps} steps");
            world.ends_all(at)
        })
    })
}
/// The last tie is just leaving. The member that stands has got its new parent already, and another one of the group is still to come. That one goes to
/// another group or session first. So it isn't there any more as its own turn comes, and yet somebody looks at the group.
#[test]
fn a_move_beside_an_end_leaves_nobody_standing() {
    alone("family::tests::ties::a_move_beside_an_end_leaves_nobody_standing", || {
        first_process_of_each(2, |what, at, first| {
            let (mut world, leader) = World::begins(at, first);
            let tie = world.child(at, &leader);
            let stands = world.child_in(at, &tie, None);
            // Its threads don't stand yet, so its parent takes it for one that runs, and hands it over with those.
            assert!(stops_by(at, &stands, Signal::SIGSTOP));
            for _ in 0..2 * AT_ONCE {
                world.child(at, &tie);
            }
            let other = world.child_in(at, &tie, Some(&stands));
            let is_new_ones = |known: &mut Known<Fake>, _: &mut At<'_, _>| {
                [&stands, &other].map(|one| known.stands_with(one.pid).is_some_and(|its| its.pid == first.pid))
            };
            while !(first.family.known).with(at, is_new_ones)[0] {
                assert!(!tie.leaves(&mut at.lend(), end_of(tie.pid)), "it's gone already")
            }
            assert!(!(first.family.known).with(at, is_new_ones)[1], "one hold takes them all");
            if what == 0 {
                assert_eq!(other.moves(at, ToGroup { who: None, group: None }), Ok(()))
            } else {
                let begins = other.begins_a_session(at);
                assert_eq!(begins, Ok(Session::made_by(other.pid)))
            }
            world.ends(at, &tie);
            assert_eq!(hears(at, &stands), LET_GO, "what is left of the group hears, by way {what}");
            world.ends_all(at)
        })
    })
}
/// Whoever was killed stands no more, though nobody has told it to go on. It may be the tie itself, or another member *(record: `orphaned_ties`)*.
#[test]
fn whoever_was_killed_doesnt_stand() {
    alone("family::tests::ties::whoever_was_killed_doesnt_stand", || {
        first_process_of_each(2, |what, at, first| {
            let (mut world, leader) = World::begins(at, first);
            let tie = world.child_in(at, &leader, None);
            let rest = world.child(at, &tie);
            let member = world.child(at, &tie);
            let killed = if what == 0 { &tie } else { &member };
            stands_by(at, first, killed, Signal::SIGSTOP);
            is_killed(at, first, killed);
            world.ends(at, &tie);
            assert_eq!(hears(at, &rest), (None, false), "what the one that runs hears, by way {what}");
            world.ends_all(at)
        })
    })
}
/// The group's tie has a smaller number than whoever has made the group. It counts, and once it ends too, nobody ties the group.
#[test]
fn a_tie_that_is_older_than_its_group_counts() {
    alone("family::tests::ties::a_tie_that_is_older_than_its_group_counts", || {
        first_process(|at, first| {
            let (mut world, leader) = World::begins(at, first);
            let older = world.child(at, &leader);
            let maker = world.child_in(at, &leader, None);
            let member = world.orphan_in(at, &leader, &maker);
            moves(at, &leader, &older, Some(&maker));
            stands_by(at, first, &member, Signal::SIGSTOP);
            world.ends(at, &maker);
            assert_eq!(hears(at, &member), (None, true), "what the member hears after 1 end");
            world.ends(at, &older);
            assert_eq!(hears(at, &member), LET_GO, "what the member hears after 2 ends");
            world.ends_all(at)
        })
    })
}
/// Many stand, and their last tie ends. Between any two holds each of them either stands or has heard SIGHUP. In one of the two ways a hold ends between
/// the two signals of a member, because one process more has been passed before. Then that member is killed. It goes only after the tie, and those behind
/// it hear both signals too.
#[test]
fn whoever_goes_on_has_hung_up() {
    alone("family::tests::ties::whoever_goes_on_has_hung_up", || {
        first_process_of_each(2, |what, at, first| {
            const MANY: usize = if cfg!(miri) { 70 } else { 200 };
            let (mut world, leader) = World::begins(at, first);
            for _ in 0..what {
                world.child(at, &leader);
            }
            let tie = world.child(at, &leader);
            let maker = world.child_in(at, &tie, None);
            let mut all: Vec<_> = (1..MANY).map(|_| world.child(at, &maker)).collect();
            all.push(maker);
            for one in &all {
                stands_by(at, first, one, Signal::SIGSTOP)
            }
            // A look takes the signal, so this remembers who has heard it.
            let mut has_heard = [false; MANY];
            let mut halfway = None;
            while halfway.is_none() && !tie.leaves(&mut at.lend(), end_of(tie.pid)) {
                for (one, has_heard) in all.iter().zip(&mut has_heard) {
                    let (hangs_up, stands) = hears(at, one);
                    *has_heard |= hangs_up.is_some();
                    assert!(stands || *has_heard, "one goes on and hasn't heard SIGHUP");
                    if stands && *has_heard {
                        halfway = Some(one.pid)
                    }
                }
            }
            MET.fetch_add(u32::from(halfway.is_some()), Ordering::Relaxed);
            for one in all.iter().filter(|one| Some(one.pid) == halfway) {
                is_killed(at, first, one);
                world.ends(at, one)
            }
            world.ends(at, &tie);
            for (one, has_heard) in all.iter().zip(has_heard) {
                if Some(one.pid) != halfway {
                    let (hangs_up, stands) = hears(at, one);
                    assert_eq!((hangs_up.is_some() || has_heard, stands), (true, false), "each of the others")
                }
            }
            if what == 1 {
                assert!(MET.load(Ordering::Relaxed) > 0, "no hold ends between a member's two signals")
            }
            world.ends_all(at)
        });
    })
}
/// So often [`whoever_goes_on_has_hung_up`] has met somebody halfway.
static MET: AtomicU32 = AtomicU32::new(0);
