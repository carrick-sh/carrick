//! How a container ends that has many processes. The kernel is the one that ships, on the fake CPU, because only
//! there a CPU can be held between two portions of the kills.
use carrick_kernel::*;
use carrick_ladder::{
    alone::alone,
    fake_cpu::{FakeCpu, Host, Step},
    hosted::{HERE, PAGE, Slow, THERE, boot_with, code, launch_as, stop},
    toy::load_code,
};
use carrick_mem::{Bytes, NoMemory, Pool, Pooled, Ref, Sys, as_dyn};
use carrick_sync::{
    Alerts, At, Drain, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
};
use carrick_wire::{End, How, News, PersonalityName, StartError};
use std::{
    mem::take,
    sync::{Mutex, MutexGuard},
};

const CROWDED: PersonalityName = PersonalityName::of(b"crowded");
/// More than are killed in one hold of the lock, and the first process too.
const OTHERS: usize = 40;
const PORTION: usize = 16;
/// How each process of the crowd has ended.
static ENDS: Mutex<Vec<How>> = Mutex::new(Vec::new());
fn ends() -> MutexGuard<'static, Vec<How>> {
    ENDS.lock().expect("a panic ends the process")
}

/// Its first program makes a crowd in its own container, starts two others beside it, and sleeps. Each of those has a
/// container of its own, and ends the crowd's.
struct Crowded<S: Sys> {
    threads: Pool<Member<S>>,
    processes: Pool<Does>,
    crowd: Locked<Crowd<S>, FamilyL, S>,
    never: Gate<Never, ObjectL, S>,
}
/// Its first process, until that ends. A child is there before anybody else gets this lock.
struct Crowd<S: Sys>(Option<Ref<Process<S>>>);
impl<S: Sys> Law for Crowd<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Never;
impl State for Never {
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what never comes";
    fn ready(&self, (): &()) -> bool {
        false
    }
    fn take(&mut self, (): &()) {}
}
#[derive(Clone, Copy)]
enum Does {
    /// The first one.
    Gathers,
    Sleeps,
    Ends(Kill),
}
/// The two that end it, by the only byte that they are launched with, and where each stops before that.
const ENDERS: [(Kill, u64); 2] = [(Kill::OutOfMemory, HERE), (Kill::Asked, THERE)];
struct Member<S: Sys> {
    all: &'static Crowded<S>,
    does: Does,
}
impl<S: Sys> Crowded<S> {
    fn new() -> Self {
        Crowded {
            threads: Pool::new::<S>(),
            processes: Pool::new::<S>(),
            crowd: Locked::new(Crowd(None)),
            never: Gate::new(Never),
        }
    }
    fn roles(&'static self, at: &mut At<'_, Top>, does: Does) -> Result<Roles<S>, NoMemory> {
        let process = Ref::new(at, &self.processes, does)?;
        let thread = Ref::new(at, &self.threads, Member { all: self, does })?;
        Ok(Roles {
            process: as_dyn!(process, dyn ProcessRole<S>),
            thread: as_dyn!(thread, dyn ThreadRole<S>),
        })
    }
    fn gathers(&'static self, cx: &mut Cx<'_, S>) -> Result<(), StartError> {
        for _ in 0..OTHERS {
            let child = self.roles(&mut cx.at, Does::Sleeps)?;
            let child = cx.fork(child, |_| ()).expect("there is memory");
            let child = self.crowd.with(&mut cx.at, |_, at| {
                child.commit(at, |_| Ok::<_, Killed>(()))
            });
            drop(child.expect("nobody kills it yet"))
        }
        let us = cx.process().clone();
        self.crowd.with(&mut cx.at, |crowd, _| crowd.0 = Some(us));
        for n in 0..ENDERS.len() {
            let ender = Launch {
                personality: CROWDED,
                payload: Bytes::new(&mut cx.at, &[n as u8])?.share(&mut cx.at)?,
                stdio: [None, None, None],
            };
            drop(cx.kernel().launch(&mut cx.at, ender)?)
        }
        self.sleeps(cx);
        drop(self.crowd.with(&mut cx.at, |crowd, _| crowd.0.take()));
        Ok(())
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
        let ender = what.payload.first().map(|n| ENDERS[usize::from(*n)].0);
        Ok(self.roles(at, ender.map_or(Does::Gathers, Does::Ends))?)
    }
    /// Only the enders have code.
    fn load(&self, cx: &mut Cx<'_, S>, what: &Launch<S>) -> Result<(), StartError> {
        let Some(n) = what.payload.first() else {
            return Ok(());
        };
        let (_, at) = ENDERS[usize::from(*n)];
        load_code(cx, &code(&[Step::Load(at), Step::Call([0; 3])]))
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
}
impl<S: Sys> Pooled for Member<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ThreadRole<S> for Member<S> {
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
            Does::Sleeps => self.all.sleeps(cx),
            Does::Ends(_) => unreachable!("its code makes no mistake"),
        }
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        unreachable!("nobody posts an alert")
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl Pooled for Does {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> ProcessRole<S> for Does {
    fn ending(&self, _: &mut LastOut<'_, S>, end: End) {
        if !matches!(self, Does::Ends(_)) {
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
        let mut slow = Slow::new(PAGE);
        let mut serve = |host: &mut Host| slow.serve(host, |_, _| ());
        ENDERS.iter().for_each(|(_, at)| host.hold(*at));
        launch_as(&mut host, CROWDED, 1, [0; 3], &[]);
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
