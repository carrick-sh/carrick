//! How a container ends that has many processes, how much memory it uses, and what the host hears of one that goes on. The kernel is the one that
//! ships, on the fake CPU, because only there a CPU can be held between two portions of the kills.
use carrick_arch::{Access, Pages, Rights, UserVa, VaRange};
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hosted::{
        HERE, PAGE, Slow, THERE, WAIT, boot_with, code, kill, launch_as, only_one_is_at, stop,
    },
    toy::load_code,
};
use carrick_mem::{
    Bytes, Goes, Held, Mapped, Mark, NewMapping, NoMemory, Pool, Pooled, Ref, Sys, as_dyn,
};
use carrick_sync::{
    Alerts, At, Drain, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
};
use carrick_wire::{End, How, News, PersonalityName, Request, StartError};
use std::{
    mem::take,
    sync::{Mutex, MutexGuard},
};

const CROWDED: PersonalityName = PersonalityName::of(b"crowded");
/// More than are killed in one hold of the lock, and the first process too.
const OTHERS: usize = 40;
const TWO_MIB: u64 = 2 << 20;
const PORTION: usize = 16;
/// How each process of the crowd has ended.
static ENDS: Mutex<Vec<How>> = Mutex::new(Vec::new());
fn ends() -> MutexGuard<'static, Vec<How>> {
    ENDS.lock().expect("a panic ends the process")
}

/// Its first program makes a crowd in its own container, starts two others beside it, and sleeps. Each of those has a
/// container of its own, and ends the crowd's.
///
/// If the first one is launched with a standard output, it only hands that to a child, and sleeps.
struct Crowded<S: Sys> {
    threads: Pool<Member<S>>,
    processes: Pool<Whole<S>>,
    crowd: Locked<Crowd<S>, FamilyL, S>,
    /// The first program's, until it hands it on.
    output: Locked<Output<S>, ObjectL, S>,
    never: Gate<Never, ObjectL, S>,
}
struct Output<S: Sys>(Option<Ref<Stream<S>>>);
impl<S: Sys> Law for Output<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Its first process, until that ends. A child is there before anybody else gets this lock.
struct Crowd<S: Sys>(Option<Ref<Process<S>>>);
impl<S: Sys> Law for Crowd<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Never;
impl State for Never {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what never comes";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
#[derive(Clone, Copy)]
enum Does {
    /// The first one.
    Gathers,
    /// Or this one.
    HandsOver,
    /// Its child, which has the output.
    Leaves,
    Sleeps,
    /// The first one, and it looks how much its container uses.
    Counts,
    Ends(Kill),
}
/// The two that end it, by the only byte that they are launched with, and where each stops before that. Both stop at [`WAIT`] first.
/// There the host answers what their CPUs have asked it. If a CPU found such an answer only after its last stop, it would look for
/// another thread first, and could run the crowd's first process before the ender's call.
const ENDERS: [(Kill, u64); 2] = [(Kill::OutOfMemory, HERE), (Kill::Asked, THERE)];
struct Member<S: Sys> {
    all: &'static Crowded<S>,
    does: Does,
}
/// A process, and the output that it closes at its end.
struct Whole<S: Sys> {
    does: Does,
    output: Locked<Output<S>, ObjectL, S>,
}
impl<S: Sys> Crowded<S> {
    fn new() -> Self {
        Crowded {
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            crowd: Locked::new(Crowd(None)),
            output: Locked::new(Output(None)),
            never: Gate::new(Never),
        }
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        does: Does,
        output: Option<Ref<Stream<S>>>,
    ) -> Result<Roles<S>, NoMemory> {
        let process = Ref::new(
            at,
            &self.processes,
            Whole {
                does,
                output: Locked::new(Output(output)),
            },
        )?;
        let thread = Ref::new(at, &self.threads, Member { all: self, does })?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    fn has_a_child(
        &'static self,
        cx: &mut Cx<'_, S>,
        does: Does,
        output: Option<Ref<Stream<S>>>,
    ) -> Result<(), NoMemory> {
        let child = self.roles(&mut cx.at, does, output)?;
        let child = cx
            .fork(child, |_| Goes::Too, |_| ())
            .expect("there is memory");
        let child = self.crowd.with(&mut cx.at, |_, at| {
            child.commit(at, |_| Ok::<_, Killed>(()))
        });
        drop(child.expect("nobody kills it yet"));
        Ok(())
    }
    fn hands_over(&'static self, cx: &mut Cx<'_, S>) -> Result<(), NoMemory> {
        let output = self.output.with(&mut cx.at, |output, _| output.0.take());
        self.has_a_child(cx, Does::Leaves, output)?;
        self.sleeps(cx);
        Ok(())
    }
    fn gathers(&'static self, cx: &mut Cx<'_, S>) -> Result<(), StartError> {
        for _ in 0..OTHERS {
            self.has_a_child(cx, Does::Sleeps, None)?
        }
        let us = cx.process().clone();
        self.crowd.with(&mut cx.at, |crowd, _| crowd.0 = Some(us));
        for n in 0..ENDERS.len() {
            let ender = Launch {
                personality: CROWDED,
                payload: Bytes::new(&mut cx.at, &[n as u8])?.share(&mut cx.at)?,
                stdio: [None, None, None],
                image: None,
            };
            drop(cx.kernel().launch(&mut cx.at, ender)?)
        }
        self.sleeps(cx);
        drop(self.crowd.with(&mut cx.at, |crowd, _| crowd.0.take()));
        Ok(())
    }
    /// Nobody else runs before it has ended: it has the only CPU, and never sleeps.
    fn counts(&'static self, cx: &mut Cx<'_, S>) {
        const STACK: usize = 4;
        let uses = |cx: &mut Cx<'_, S>| cx.process().container().clone().uses(&mut cx.at);
        let mut want = STACK + 1;
        assert_eq!(uses(cx), Pages(want), "a stack and the first table");

        let start = UserVa::new(TWO_MIB).expect("a user address");
        let pages = VaRange {
            start,
            pages: Pages(10),
        };
        let new = NewMapping {
            rights: Some(Rights {
                write: true,
                execute: false,
            }),
            mark: Mark(0),
            what: Mapped::Private(None),
        };
        let mapped = (cx.space).change(&mut cx.at, &cx.me, |all, at| {
            all.map(at, &cx.me, pages, new)
        });
        mapped.expect("there is room");
        assert_eq!(uses(cx), Pages(want), "nobody has touched a page yet");
        // From the last one down, so each comes alone. One that came along could go again with a fork, because nobody has used it.
        for page in (0..10).rev() {
            let page = UserVa::new(TWO_MIB + page * PAGE as u64).expect("a user address");
            let done = (cx.space).resolve(&mut cx.at, &cx.me, page, Access::Write);
            done.expect("it may be written");
        }
        want += 10 + 3;
        assert_eq!(uses(cx), Pages(want), "ten pages and the tables for them");

        let sleeps = |cx: &mut Cx<'_, S>| {
            let roles = self.roles(&mut cx.at, Does::Sleeps, None);
            roles.expect("there is memory")
        };
        let role = sleeps(cx).thread;
        let sibling = cx.sibling(role, |_, _| ()).expect("there is memory");
        let sibling = self.crowd.with(&mut cx.at, |_, at| {
            sibling.commit(at, |_| Ok::<_, Killed>(()))
        });
        drop(sibling.expect("nobody kills it"));
        want += STACK;
        assert_eq!(uses(cx), Pages(want), "a second thread");

        let child = sleeps(cx);
        let child = cx.lend(child, Maker::GoesOn, |_, _| ());
        let child = child.expect("there is memory");
        let child = self.crowd.with(&mut cx.at, |_, at| {
            child.commit(at, |_| Ok::<_, Killed>(()))
        });
        drop(child.expect("nobody kills it"));
        want += STACK;
        assert_eq!(uses(cx), Pages(want), "a child in its parent's memory");

        // More than are asked in one hold.
        for _ in 0..70 {
            self.has_a_child(cx, Does::Sleeps, None)
                .expect("there is memory");
            want += STACK + 1
        }
        assert_eq!(uses(cx), Pages(want), "children that have touched nothing");

        let mut held = Held::nothing(cx.process().container().tally().clone());
        held.one_more();
        held.one_more();
        assert_eq!(uses(cx), Pages(want + 2), "what somebody holds for it");
        held.one_less();
        assert_eq!(uses(cx), Pages(want + 1), "one of the two is left");
        drop(held);
        assert_eq!(uses(cx), Pages(want), "nobody holds anything any more");

        let gone = (cx.space).change(&mut cx.at, &cx.me, |all, at| all.unmap(at, &cx.me, pages));
        gone.expect("it's mapped");
        // One table is left. Two programs have it, and each has half of it, rounded up. So the sum is one frame too high.
        want = want - 10 - 4 + 2;
        assert_eq!(uses(cx), Pages(want), "the pages and their tables are gone")
    }
    fn sleeps(&self, cx: &mut Cx<'_, S>) {
        let end = self.never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(end.is_err(), "it never comes")
    }
}
impl<S: Sys> Personality<S> for Crowded<S> {
    fn name(&self) -> PersonalityName {
        CROWDED
    }
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let ender = what.payload.first();
        let ender = ender.map(|n| match ENDERS.get(usize::from(*n)) {
            Some((why, _)) => Does::Ends(*why),
            None => Does::Counts,
        });
        let [_, output, _] = &what.stdio;
        let first = match output {
            Some(_) => Does::HandsOver,
            None => Does::Gathers,
        };
        let roles = self.roles(at, ender.unwrap_or(first), None)?;
        if let Some(output) = output {
            self.output
                .with(at, |ours, _| ours.0 = Some(output.clone()))
        }
        Ok(roles)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> Pooled for Member<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ThreadRole<S> for Member<S> {
    /// Only the enders have code that makes a call. Whoever has an output stops once, and is in trouble after that.
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let Some(n) = what.payload.first() else {
            return match what.stdio {
                [_, Some(_), _] => load_code(cx, &code(&[Step::Load(HERE)])),
                _ => Ok(()),
            };
        };
        let Some((_, at)) = ENDERS.get(usize::from(*n)) else {
            return Ok(());
        };
        let steps = [Step::Load(WAIT), Step::Load(*at), Step::Call([0; 3])];
        load_code(cx, &code(&steps))
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let Does::Ends(why) = self.does else {
            unreachable!("nobody else has code")
        };
        let crowd = &self.all.crowd;
        let first = crowd.with(&mut cx.at, |crowd, _| crowd.0.clone());
        let first = first.expect("it's still there");
        first.container().end(&mut cx.at, why);
        cx.end_process(End {
            how: How::Exited,
            code: 0,
        })
    }
    /// Whoever has no code is in trouble at the first step, and then does all that it does.
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        match self.does {
            Does::Gathers => self.all.gathers(cx).expect("there is memory"),
            Does::HandsOver => self.all.hands_over(cx).expect("there is memory"),
            Does::Leaves => cx.end_process(End {
                how: How::Exited,
                code: 0,
            }),
            Does::Sleeps => self.all.sleeps(cx),
            Does::Counts => {
                self.all.counts(cx);
                cx.end_process(End {
                    how: How::Exited,
                    code: 0,
                })
            }
            Does::Ends(_) => unreachable!("its code makes no mistake"),
        }
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl<S: Sys> Pooled for Whole<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ProcessRole<S> for Whole<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, end: End) {
        drop(
            self.output
                .with(&mut last.at(), |output, _| output.0.take()),
        );
        if !matches!(self.does, Does::Ends(_)) {
            ends().push(end.how)
        }
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, _: &mut StallReport) {}
}

/// Memory runs out, and the container is to end. Its first members have been killed, and none of them has been queued
/// yet. Meanwhile somebody else asks for the same end, on another CPU, and comes to all the others first. They end for
/// want of memory too: that's what the container has ended for.
#[test]
fn a_container_ends_for_one_reason() {
    alone("a_container_ends_for_one_reason", || {
        let mut host = boot_with(4, 64 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Crowded::new()))
        });
        // A CPU that is held for longer than a slice would run whoever has just been killed before it goes on with the second end.
        host.stop_the_clock();
        let mut slow = Slow::new(PAGE);
        let mut serve = |host: &mut Host| slow.serve(host, |_, _| ());
        ENDERS.iter().for_each(|(_, at)| host.hold(*at));
        host.hold(WAIT);
        launch_as(&mut host, CROWDED, 1, [0; 3], &[]);
        serve(&mut host);
        assert_eq!(host.held().len(), 2, "both are there");
        host.let_go(WAIT);
        serve(&mut host);
        assert_eq!(host.held().len(), 2, "both are about to end it");
        let held = host.held();
        let first = held.iter().find(|(_, at)| *at == HERE);
        let (first, _) = *first.expect("one of the two");

        host.hold_waker(first);
        host.let_go(HERE);
        serve(&mut host);
        assert_eq!(host.held().len(), 2, "the first one has woken nobody yet");
        host.let_go(THERE);
        serve(&mut host);
        assert_eq!(host.held().len(), 1, "the other one is done");
        let already = ends().len();
        assert!(already > OTHERS - PORTION, "{already} have ended by now");
        host.let_go_waker(first);
        serve(&mut host);
        let ends = take(&mut *ends());
        let want = [How::OutOfMemory; 1 + OTHERS];
        assert_eq!(ends, want, "why everybody has ended");
        let end = End {
            how: How::OutOfMemory,
            code: 0,
        };
        assert_eq!(slow.news, [(1, News::Loaded), (1, News::Ended(end))]);
        stop(host)
    })
}

/// What a container uses goes up and down with its pages, page tables, stacks and pipes. A memory that two programs share counts once.
#[test]
fn a_container_knows_how_much_it_uses() {
    alone("a_container_knows_how_much_it_uses", || {
        let mut host = boot_with(1, 64 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Crowded::new()))
        });
        host.stop_the_clock();
        let mut slow = Slow::new(PAGE);
        let neither_of_the_enders = ENDERS.len() as u8;
        launch_as(&mut host, CROWDED, 1, [0; 3], &[neither_of_the_enders]);
        slow.serve(&mut host, |_, _| ());
        let end = End {
            how: How::Exited,
            code: 0,
        };
        assert_eq!(slow.news, [(1, News::Loaded), (1, News::Ended(end))]);
        stop(host)
    })
}

/// A child has the only output of its container, and leaves. Its parent sleeps, so the container goes on, and nothing else is
/// to be told. The host hears that the output is closed before the only CPU sleeps.
#[test]
fn a_childs_close_is_heard_while_its_parent_sleeps() {
    alone("a_childs_close_is_heard_while_its_parent_sleeps", || {
        let mut host = boot_with(1, 64 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Crowded::new()))
        });
        let mut slow = Slow::new(PAGE);
        host.hold(HERE);
        launch_as(&mut host, CROWDED, 1, [0, 1, 0], &[]);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, HERE);

        host.let_go(HERE);
        let next = host.next_request();
        assert_eq!(*ends(), [How::Exited], "the child has ended, and only that");
        let next = next.expect("a child's output is closed, and nobody rings");
        assert!(matches!(next.request, Request::Close { .. }));
        slow.take(&mut host, next);
        assert!(host.next_request().is_none(), "nothing follows it");
        assert_eq!(slow.news, [(1, News::Loaded)], "the container goes on");

        kill(&mut host, 1);
        slow.serve(&mut host, |_, _| ());
        let killed = News::Ended(End {
            how: How::Killed,
            code: 0,
        });
        assert_eq!(slow.news, [(1, News::Loaded), (1, killed)]);
        stop(host)
    })
}
