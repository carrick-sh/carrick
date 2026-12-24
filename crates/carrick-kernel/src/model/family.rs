//! A personality that has nothing but a family, which knows each process from its commit until it leaves. Linux's own
//! family takes its place once that is there. The scenarios need four things of it: a commit, a kill for everybody, a signal
//! for everybody, and that a process which leaves is forgotten.
use super::{forks::hears, machine::first_program, platform::top};
use crate::*;
use carrick_mem::{Bytes, Map, NoMemory, Pool, Pooled, Ref, Sys, Vacant, as_dyn};
use carrick_sync::{Alert, Alerts, At, Drain, FamilyL, Killed, Law, Level, Locked, Top};
use carrick_wire::{End, How, PersonalityName, StartError, wrong};

const KIN: PersonalityName = PersonalityName::of(b"kin");

/// What a program does: its only call. It makes that again and again, until its process ends.
pub type Program<S> = fn(&mut Cx<'_, S>, &Its<S>);
/// One that has nothing left to do.
pub fn leaves<S: Sys>(cx: &mut Cx<'_, S>, _: &Its<S>) {
    cx.end_process(End {
        how: How::Exited,
        code: 0,
    })
}
/// Somebody has ended this program's process, and it's still in its call.
pub fn knows_of_its_end<S: Sys>(cx: &Cx<'_, S>) {
    let alive = cx.me.word().alive().is_ok();
    assert!(
        !alive,
        "a process was ended, and its thread hasn't heard of it"
    )
}

pub struct Family<S: Sys> {
    known: Locked<Known<S>, FamilyL, S>,
    roles: Pool<Its<S>>,
}
/// By the family's own numbers, of which the core knows none.
struct Known<S: Sys> {
    all: Map<Number, Member<S>, S>,
    next: Number,
}
struct Member<S: Sys> {
    process: Ref<Process<S>>,
    thread: Ref<Thread<S>>,
    told: Told,
}
/// How many signals a process has got that were sent to everybody. Linux's family counts them too (`SentToMany`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Told(pub u32);
/// Its thread has to take one.
const SIGNAL: Alert = Alert::new(1);
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Number(u32);
impl Number {
    /// The launch's. Each fork takes the next one.
    const FIRST: Number = Number(1);
}
type Place<S> = Vacant<Number, Member<S>, S>;
impl<S: Sys> Law for Known<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// What the personality keeps for a process, and for its thread.
pub struct Its<S: Sys> {
    pub family: &'static Family<S>,
    number: Number,
    program: Program<S>,
}
impl<S: Sys> Pooled for Its<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}

pub fn add<S: Sys>(kinds: &mut Kinds<S>, at: &mut At<'_, Top>) -> Result<(), NoMemory> {
    let family = Family {
        known: Locked::new(Known {
            all: Map::new(),
            next: Number::FIRST,
        }),
        roles: Pool::new::<S>(),
    };
    kinds.add(at, family)
}
/// The first process of a container of its own.
pub fn launch<S: Sys>(kernel: &'static Kernel<S>, program: Program<S>) -> Ref<Process<S>> {
    let at = &mut top();
    let twice = first_program().set(program);
    assert!(twice.is_ok(), "there is one launch in each order");
    let what = Launch {
        personality: KIN,
        payload: Bytes::new(at, &[])
            .and_then(|payload| payload.share(at))
            .expect("there is memory"),
        stdio: [None, None, None],
    };
    kernel.launch(at, what).expect("nobody stops it")
}

/// A child with all that its commit needs.
pub struct Ready<'a, S: Sys> {
    ready: ForkReady<'a, S>,
    number: Number,
    place: Place<S>,
    parent: Number,
    /// Its parent, when the fork began.
    told: Told,
}
/// Why there is no child.
#[derive(Debug)]
pub enum NoChild {
    Killed,
    /// Its parent has been told something meanwhile that the child would never hear.
    Signal,
}
impl From<Killed> for NoChild {
    fn from(_: Killed) -> Self {
        NoChild::Killed
    }
}
impl<S: Sys> Its<S> {
    pub fn fork<'a>(&self, cx: &mut Cx<'a, S>, program: Program<S>) -> Ready<'a, S> {
        let place = Vacant::new(&mut cx.at).expect("there is memory");
        let known = &self.family.known;
        let told = known.with(&mut cx.at, |known, _| known.told(self.number));
        let (number, roles) = self
            .family
            .new_member(&mut cx.at, program)
            .expect("there is memory");
        let ready = cx.fork(roles, |_| ()).ok();
        Ready {
            ready: ready.expect("there is memory"),
            number,
            place,
            parent: self.number,
            told,
        }
    }
}
impl<S: Sys> Family<S> {
    fn new_member(
        &'static self,
        at: &mut At<'_, Top>,
        program: Program<S>,
    ) -> Result<(Number, Roles<S>), NoMemory> {
        let number = self.known.with(at, |known, _| {
            let number = known.next;
            known.next.0 += 1;
            number
        });
        let its = Its {
            family: self,
            number,
            program,
        };
        let its = Ref::new(at, &self.roles, its)?;
        let roles = Roles {
            process: as_dyn!(its.clone(), dyn ProcessRole<S>),
            thread: as_dyn!(its, dyn ThreadRole<S>),
        };
        Ok((number, roles))
    }
    /// The commit, and the family hears of the child in the same hold.
    pub fn commit(&self, at: &mut At<'_, Top>, child: Ready<'_, S>) -> Result<Forked<S>, NoChild> {
        let Ready {
            ready,
            number,
            place,
            parent,
            told,
        } = child;
        let commit = |known: &Known<S>, at: &mut At<'_, _>| {
            let has_news = known.told(parent) != told && !wrong!(ForkMissesASignalToAll);
            let look = |_: &mut At<'_, _>| {
                if has_news {
                    Err(NoChild::Signal)
                } else {
                    Ok(())
                }
            };
            ready.commit(at, look)
        };
        if wrong!(FamilyHearsLater) {
            let forked = self.known.with(at, |known, at| commit(known, at))?;
            (self.known).with(at, |known, _| {
                known.add(place, number, (&forked.process, &forked.thread))
            });
            return Ok(forked);
        }
        self.known.with(at, |known, at| {
            let forked = commit(known, at)?;
            known.add(place, number, (&forked.process, &forked.thread));
            Ok(forked)
        })
    }
    /// Sends everybody that it knows a signal, in one hold.
    pub fn tells_all(&self, at: &mut At<'_, Top>) {
        self.known.with(at, |known, at| {
            let mut next = Number(0);
            while let Some((&number, _)) = known.all.starting_at(&next) {
                let member = known.all.get_mut(&number).expect("it was just there");
                member.told.0 += 1;
                member.thread.post(at, SIGNAL);
                next = Number(number.0 + 1)
            }
        })
    }
    /// How often it has told each of those that are there now.
    pub fn who_was_told(&self, at: &mut At<'_, Top>) -> Vec<Told> {
        self.known.with(at, |known, _| {
            let numbers = (0..known.next.0).map(Number);
            let all = numbers.filter_map(|number| known.all.get(&number));
            all.map(|member| member.told).collect()
        })
    }
    /// Kills everybody that it knows, in one hold.
    pub fn end_all(&self, at: &mut At<'_, Top>) {
        self.known.with(at, |known, at| {
            let mut next = known.all.starting_at(&Number(0));
            while let Some((number, member)) = next {
                member.process.end(at, Kill::Asked);
                next = known.all.starting_at(&Number(number.0 + 1))
            }
        })
    }
}
impl<S: Sys> Known<S> {
    fn add(
        &mut self,
        place: Place<S>,
        number: Number,
        (process, thread): (&Ref<Process<S>>, &Ref<Thread<S>>),
    ) {
        let member = Member {
            process: process.clone(),
            thread: thread.clone(),
            told: Told::default(),
        };
        let twice = self.all.insert(place, number, member);
        assert!(twice.is_none(), "two have one number")
    }
    fn told(&self, number: Number) -> Told {
        self.all.get(&number).expect("whoever forks is there").told
    }
}

impl<S: Sys> Personality<S> for Family<S> {
    fn name(&self) -> PersonalityName {
        KIN
    }
    fn admit(&'static self, at: &mut At<'_, Top>, _: &Launch<S>) -> Result<Roles<S>, StartError> {
        let program = first_program().get().expect("`launch` set it");
        let (_, roles) = self.new_member(at, *program)?;
        Ok(roles)
    }
    /// It makes itself known, as Linux's first process will.
    fn load(&self, cx: &mut Cx<'_, S>, _: &Launch<S>) -> Result<(), StartError> {
        let place = Vacant::new(&mut cx.at)?;
        let new = (cx.process(), cx.thread());
        (self.known).with(&mut cx.at, |known, _| known.add(place, Number::FIRST, new));
        Ok(())
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        unreachable!("the idle check doesn't run here")
    }
}
impl<S: Sys> ThreadRole<S> for Its<S> {
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let not_told = cx.process().not_told(&mut cx.at.lend());
        assert!(not_told.is_none(), "a process ends, and its thread goes on");
        (self.program)(cx, self)
    }
    fn trouble(&self, _: &mut Cx<'_, S>, t: Trouble) {
        unreachable!("no program here makes a mistake: {t:?}")
    }
    fn attention(&self, _: &mut Cx<'_, S>, _: Alerts) {
        hears()
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl<S: Sys> ProcessRole<S> for Its<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, _: End) {
        let known = &self.family.known;
        let known = known.with(&mut last.at(), |known, _| known.all.remove(&self.number));
        assert!(known.is_some(), "its family has never heard of it")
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
