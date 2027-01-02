//! A personality that has only what the core's own scenarios need. Its programs make a child, with a copy of the memory or in the same
//! memory. They make threads, wait, and end. A program is a function here.
//!
//! It keeps one list of who lives, under a lock at the family's level. A child is committed and gets onto that list in one hold, as
//! [`ForkReady::commit`] asks of every personality. It also has a [`House`], for scenarios whose threads
//! have to stand still. There is no parent, no signal, no wait for a child's end and no number that a program
//! could see: no scenario of the core needs one. What a personality makes of these is its own, and so are the scenarios about that.
use super::{
    halts::House,
    machine::{first_program, has_been_told, starts_with},
    platform::top,
};
use crate::*;
use carrick_mem::{Bytes, Goes, Pool, Pooled, Ref, Sys, TakeError, as_dyn};
use carrick_sync::{
    Alerts, At, Drain, Ended, FamilyL, Gate, Hears, Killed, Law, Level, Locked, ObjectL, SignalsL,
    State, Top, UnlessKilled, Until,
};
use carrick_wire::{End, How, PersonalityName, StartError};
use std::{
    cell::Cell,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

const PLAIN: PersonalityName = PersonalityName::of(b"plain");

/// What a program does: its only call. It makes that again and again, until its process ends.
pub type Program<S> = fn(&mut Cx<'_, S>, &Its<S>);
/// One that has nothing left to do.
pub fn leaves<S: Sys>(cx: &mut Cx<'_, S>, _: &Its<S>) {
    cx.end_process(exited(0))
}
/// It has ended by itself, with this code.
pub fn exited(code: u32) -> End {
    End {
        how: How::Exited,
        code,
    }
}
/// Somebody has ended this program's process, and it's still in its call.
pub fn knows_of_its_end<S: Sys>(cx: &Cx<'_, S>) {
    let alive = cx.me.word().alive().is_ok();
    assert!(
        !alive,
        "a process was ended, and its thread hasn't heard of it"
    )
}

std::thread_local! {
    /// Loom runs all its threads on one, so this is the whole machine's.
    static LOADS: Cell<u32> = const { Cell::new(0) };
    static FAREWELL: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
}
/// A thread's farewell comes once it has said that it goes, and before it retires. The next one does this there.
pub fn at_the_farewell(does: impl FnOnce() + 'static) {
    FAREWELL.set(Some(Box::new(does)))
}
/// How many loads there have been since somebody asked last.
pub fn take_loads() -> u32 {
    LOADS.take()
}

/// Which process it is, counted from the first one since the launch. Nobody gets a number twice before the next launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nth(u32);
impl Nth {
    /// The one that was launched.
    pub const FIRST: Nth = Nth(1);
}
/// Who lives. Whoever is committed is in here in the same hold, and goes only when its process has ended.
struct Everybody<S: Sys>(Vec<(Nth, Ref<Process<S>>)>);
impl<S: Sys> Everybody<S> {
    fn comes(&mut self, nth: Nth, process: Ref<Process<S>>) {
        self.0.push((nth, process))
    }
    fn goes(&mut self, nth: Nth) {
        let place = self.0.iter().position(|(one, _)| *one == nth);
        drop(self.0.remove(place.expect("whoever ends is on the list")))
    }
}
impl<S: Sys> Law for Everybody<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// Nobody waits for it, but for whoever wants to sleep until a kill.
struct Nothing;
impl State for Nothing {
    type Shared = ();
    type Want = ();
    type Got = ();
    const NAME: &'static str = "what never comes";
    fn ready(&self, _: &(), (): &()) -> bool {
        false
    }
    fn take(&mut self, _: &(), (): &()) {}
}
/// A killed thread may stay here for its last word. Nobody has anything here that others need.
impl UnlessKilled for Nothing {}
impl Law for Nothing {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

struct Plain<S: Sys> {
    /// Whoever makes a child or a thread commits it under this.
    lives: Locked<Everybody<S>, FamilyL, S>,
    /// How many processes were to be. A child that nobody commits has its number too.
    numbers: AtomicU32,
    never: Gate<Nothing, ObjectL, S>,
    house: Locked<House<S>, SignalsL, S>,
    roles: Pool<Its<S>>,
}
/// What the personality keeps for a process, and for each of its threads.
pub struct Its<S: Sys> {
    plain: &'static Plain<S>,
    process: Nth,
    program: Program<S>,
    /// What comes of its load.
    load: Result<(), StartError>,
}
impl<S: Sys> Pooled for Its<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
/// A child with all that its commit needs.
pub struct Ready<'a, S: Sys> {
    ready: ForkReady<'a, S>,
    child: Nth,
}

pub fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), TakeError> {
    let plain = Plain {
        lives: Locked::new(Everybody(Vec::new())),
        numbers: AtomicU32::new(0),
        never: Gate::new(Nothing),
        house: Locked::new(House::new()),
        roles: Pool::new::<S>(),
    };
    kinds.add(at, plain)
}
/// The first process of a container of its own.
pub fn launch<S: Sys>(kernel: &'static Kernel<S>, program: Program<S>) -> Ref<Process<S>> {
    let at = &mut top();
    starts_with::<S>(program);
    let what = Launch {
        payload: Bytes::new(at, &[])
            .and_then(|payload| payload.share(at))
            .expect("there is memory"),
        stdio: [None, None, None],
        image: None,
        most_threads: None,
    };
    kernel.launch(at, PLAIN, what).expect("nobody stops it")
}

impl<S: Sys> Its<S> {
    /// As `copies`, and both run.
    pub fn fork<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> Ready<'a, S> {
        self.copies(cx, Maker::GoesOn, program)
    }
    /// The child has a copy of the memory.
    pub fn copies<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        maker: Maker,
        program: Program<S>,
    ) -> Ready<'a, S> {
        let (child, roles) = self.plain.process(&mut cx.at, program);
        let roles = roles.expect("there is memory");
        let ready = cx.fork_with(roles, |_| Goes::Too, maker, |_, _| (), |_| ());
        let ready = ready.expect("there is memory");
        Ready { ready, child }
    }
    /// The child is in this process's memory.
    pub fn shares<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        maker: Maker,
        program: Program<S>,
    ) -> Ready<'a, S> {
        let (child, roles) = self.plain.process(&mut cx.at, program);
        let ready = cx.lend(roles.expect("there is memory"), maker, |_, _| ());
        let ready = ready.expect("there is memory");
        Ready { ready, child }
    }
    /// The child begins empty, and loads. That goes as `load` says.
    pub fn launches<'a>(
        &self,
        cx: &mut Cx<'a, S>,
        load: Result<(), StartError>,
        program: Program<S>,
    ) -> Ready<'a, S> {
        let child = self.plain.number();
        let roles = self.plain.roles(&mut cx.at, child, program, load);
        let what = Bytes::new(&mut cx.at, &[]).and_then(|what| Description::of(cx, what));
        let what = what.expect("there is memory");
        let ready = cx.launch_inside(roles.expect("there is memory"), what);
        let ready = ready.expect("there is memory");
        Ready { ready, child }
    }
    /// This process waits until the child has let go of the memory.
    pub fn lend<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> Ready<'a, S> {
        self.shares(cx, Maker::Waits, program)
    }
    /// The child is there, and on the list, or it never was.
    pub fn commit(&self, at: &mut At<'_, Top>, child: Ready<'_, S>) -> Result<Nth, Killed> {
        let Ready { ready, child } = child;
        self.plain.lives.with(at, |lives, at| {
            let Forked { process, .. } = ready.commit(at, |_| Ok::<_, Killed>(()))?;
            lives.comes(child, process);
            Ok(child)
        })
    }
    /// Another thread with all that its commit needs.
    pub fn sibling<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> SiblingReady<'a, S> {
        let roles = self.plain.roles(&mut cx.at, self.process, program, Ok(()));
        let ready = cx.sibling(roles.expect("there is memory").thread, |_, _| ());
        ready.expect("there is memory")
    }
    pub fn adds(
        &self,
        cx: &mut Cx<'_, S>,
        ready: SiblingReady<'_, S>,
    ) -> Result<Ref<Thread<S>>, Killed> {
        let lives = &self.plain.lives;
        lives.with(&mut cx.at, |_, at| ready.commit(at, |_| Ok(())))
    }
    /// Both at once, for whoever is alone.
    pub fn gets_a_sibling(&self, cx: &mut Cx<'_, S>, program: Program<S>) -> Ref<Thread<S>> {
        let ready = self.sibling(cx, program);
        self.adds(cx, ready).expect("nobody ends it")
    }
    /// Only a kill ends this.
    pub fn sleeps(&self, cx: &mut Cx<'_, S>) {
        let never = &self.plain.never;
        let killed = never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(matches!(killed, Err(Ended::Killed(_))), "nothing comes")
    }
    /// Its last word needs something that never comes, and a plain kill doesn't end this.
    pub fn stays_for_its_last_word(&self, cx: &mut Cx<'_, S>) {
        let never = &self.plain.never;
        let heard = never.wait_unless_killed(&mut cx.at, &cx.me, (), Hears::OnlyAtOnce, |_| ());
        assert!(heard.is_err(), "nothing comes")
    }
    pub fn house(&self) -> &'static Locked<House<S>, SignalsL, S> {
        &self.plain.house
    }
    pub fn lives(&self) -> Lives<S> {
        Lives(self.plain)
    }
}
/// Everybody who lives, for whoever wants one of them, or all.
pub struct Lives<S: Sys>(&'static Plain<S>);
impl<S: Sys> Clone for Lives<S> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<S: Sys> Copy for Lives<S> {}
impl<S: Sys> Lives<S> {
    /// The process with this number, which lives.
    pub fn who_is(self, at: &mut At<'_, Top>, nth: Nth) -> Ref<Process<S>> {
        self.0.lives.with(at, |lives, _| {
            let its = lives.0.iter().find(|(one, _)| *one == nth);
            its.expect("it lives").1.clone()
        })
    }
    /// Kills all of them in one hold.
    pub fn end_all(self, at: &mut At<'_, Top>) {
        self.0.lives.with(at, |lives, at| {
            for (_, process) in &lives.0 {
                process.end(at, Kill::Asked)
            }
        })
    }
}
impl<S: Sys> Plain<S> {
    fn number(&self) -> Nth {
        Nth(self.numbers.fetch_add(1, Relaxed) + 1)
    }
    fn process(
        &'static self,
        at: &mut At<'_, Top>,
        program: Program<S>,
    ) -> (Nth, Result<Roles<S>, TakeError>) {
        let nth = self.number();
        (nth, self.roles(at, nth, program, Ok(())))
    }
    fn roles(
        &'static self,
        at: &mut At<'_, Top>,
        process: Nth,
        program: Program<S>,
        load: Result<(), StartError>,
    ) -> Result<Roles<S>, TakeError> {
        let its = Its {
            plain: self,
            process,
            program,
            load,
        };
        let its = Ref::new(at, &self.roles, its)?;
        Ok(Roles {
            process: as_dyn!(its.clone(), dyn ProcessRole<S>),
            thread: as_dyn!(its, dyn ThreadRole<S>),
        })
    }
}

impl<S: Sys> Named for Plain<S> {
    const NAME: PersonalityName = PLAIN;
}
impl<S: Sys> Personality<S> for Plain<S> {
    fn admit(&'static self, at: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> {
        // If there was one before, it's over: `starts_with` has looked.
        self.numbers.store(0, Relaxed);
        let (_, roles) = self.process(at, first_program::<S, Program<S>>());
        Ok(roles?)
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        unreachable!("the idle check doesn't run here")
    }
}
impl<S: Sys> ThreadRole<S> for Its<S> {
    fn begins(&self, cx: &mut Cx<'_, S>) {
        // Whoever was committed is on the list since then.
        if self.process != Nth::FIRST {
            return;
        }
        let process = cx.process().clone();
        let lives = &self.plain.lives;
        lives.with(&mut cx.at, |lives, _| lives.comes(self.process, process))
    }
    fn load(&self, _: &mut Cx<'_, S>, _: &Bytes<S>) -> Result<(), StartError> {
        LOADS.set(LOADS.get() + 1);
        self.load
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        has_been_told(cx);
        (self.program)(cx, self)
    }
    fn trouble(&self, _: &mut Cx<'_, S>, t: Trouble) {
        unreachable!("no program here makes a mistake: {t:?}")
    }
    fn attention(&self, cx: &mut Cx<'_, S>, _: Alerts) {
        House::stands_if_it_has_to(self.house(), cx)
    }
    fn ending(&self, exit: &mut Exiting<'_, S>) {
        (self.house()).with(&mut exit.at(), |house, _| house.somebody_leaves());
        if let Some(does) = FAREWELL.take() {
            does()
        }
    }
}
impl<S: Sys> ProcessRole<S> for Its<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, _: End) {
        let lives = &self.plain.lives;
        lives.with(&mut last.at(), |lives, _| lives.goes(self.process))
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {
        unreachable!("nobody here is asked")
    }
    fn oom_weight(&self) -> u8 {
        unreachable!("memory doesn't run out here")
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        unreachable!("the idle check doesn't run here")
    }
    fn describe(&self, _: &mut StallReport) {
        unreachable!("the idle check doesn't run here")
    }
}
