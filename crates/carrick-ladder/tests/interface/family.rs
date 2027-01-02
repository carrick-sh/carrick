//! Trace 3 of `DESIGN.md` section 5: a fork, another program and an exit, and whatever may meet them. It is a
//! personality with families and signals, written out from the outside as Linux's will be. Then comes what the
//! core's own container does, with nothing hidden.
//!
//! Nothing here runs. The compiler checks that each caller has what it is asked for, that nothing allocates or
//! sleeps under a lock, and the order of the locks. `SLICE2.md` 5.1 lists every pair that is held together.
use super::*;
use carrick_arch::{PAGE, Pages, Rights, UserRegs, UserVa};
use carrick_ladder::toy::ToyRegs;
use std::{fmt::Write, iter};

/// All that one launch has started, by the personality's own numbers. The core knows none of them.
struct Family<S: Sys> {
    known: Locked<Known<S>, FamilyL, S>,
    processes: Pool<Relative<S>>,
    threads: Pool<Its<S>>,
}
struct Known<S: Sys> {
    all: Map<u32, Relation<S>, S>,
    last: u32,
}
/// From its commit until somebody has waited for it. So a kill turns a number into this process, or into none.
struct Relation<S: Sys> {
    process: Ref<Process<S>>,
    thread: Ref<Thread<S>>,
    role: Ref<Relative<S>>,
    parent: u32,
}
impl<S: Sys> Law for Known<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
/// It inherits what others leave.
const FIRST: u32 = 1;

/// What the personality keeps for each process.
struct Relative<S: Sys> {
    family: &'static Family<S>,
    number: u32,
    signals: Locked<Signals, SignalsL, S>,
    children: Gate<Children<S>, ObjectL, S>,
    files: Locked<Files<S>, ObjectL, S>,
}
/// Something was sent to the whole group, and this process would end of it.
#[derive(Default)]
struct Signals(bool);
impl Law for Signals {
    /// Whoever adds one tells the thread.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
const SIGNAL: Alert = Alert::new(1);
struct Files<S: Sys>(Option<Ref<WriteEnd<S>>>);
impl<S: Sys> Law for Files<S> {
    /// Nobody waits for it.
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}

/// Each child is in exactly one of these, from its commit until it has been waited for.
struct Children<S: Sys>(Map<u32, Life, S>);
#[derive(Clone, Copy)]
enum Life {
    Lives,
    Over(End),
}
#[derive(Clone, Copy, Debug)]
enum Whom {
    Any,
    One(u32),
}
enum Child {
    Over(u32, End),
    /// None is left that it could ever be.
    Nobody,
}
impl<S: Sys> Children<S> {
    /// The first one that has ended, and whether there is any at all.
    fn look(&self, whom: Whom) -> (Option<(u32, End)>, bool) {
        let mut any = false;
        for (number, life) in each(&self.0) {
            if matches!(whom, Whom::One(one) if one != number) {
                continue;
            }
            any = true;
            if let Life::Over(end) = life {
                return (Some((number, *end)), true);
            }
        }
        (None, any)
    }
}
impl<S: Sys> State for Children<S> {
    type Shared = ();
    type Want = Whom;
    type Got = Child;
    const NAME: &'static str = "a child";
    fn ready(&self, _: &(), whom: &Whom) -> bool {
        let (over, any) = self.look(*whom);
        over.is_some() || !any
    }
    fn take(&mut self, _: &(), whom: &Whom) -> Child {
        let (Some((number, end)), _) = self.look(*whom) else {
            return Child::Nobody;
        };
        self.0.remove(&number);
        Child::Over(number, end)
    }
}
fn each<V, S: Sys>(map: &Map<u32, V, S>) -> impl Iterator<Item = (u32, &V)> {
    let mut from = Some(0);
    iter::from_fn(move || {
        let (number, v) = map.starting_at(&from?)?;
        from = number.checked_add(1);
        Some((*number, v))
    })
}

/// Why a call returned early.
enum Early {
    Refused(Refusal),
    /// A signal comes first. Afterwards the program makes the call again.
    Again,
    /// A page of the program itself has no memory.
    OutOfMemory,
    Dying,
}
enum Refusal {
    NoMemory,
    BadAddress,
    NoChild,
}
impl From<Killed> for Early {
    fn from(_: Killed) -> Self {
        Early::Dying
    }
}
impl From<TakeError> for Early {
    fn from(why: TakeError) -> Self {
        match why {
            TakeError::NoMemory => NoMemory.into(),
            TakeError::Killed(why) => why.into(),
        }
    }
}
impl From<NoMemory> for Early {
    fn from(_: NoMemory) -> Self {
        Early::Refused(Refusal::NoMemory)
    }
}
impl From<MapError> for Early {
    fn from(_: MapError) -> Self {
        Early::Refused(Refusal::NoMemory)
    }
}
impl From<NoFork> for Early {
    fn from(why: NoFork) -> Self {
        match why {
            NoFork::NoMemory => NoMemory.into(),
            NoFork::TooMany => unreachable!("there is no limit"),
            NoFork::Killed(why) => why.into(),
        }
    }
}
impl From<Ended> for Early {
    fn from(why: Ended) -> Self {
        match why {
            Ended::Killed(why) => why.into(),
            Ended::Attention(_) => Early::Again,
            Ended::TimedOut => unreachable!("nobody sets a time"),
        }
    }
}

/// `fork`. A kill may come at any step:
///
/// 1. *While everything is made.* `Cx::fork` may notice. If not, the commit does. What was made is dropped.
/// 2. *Between that and the hold.* The commit finds it, for a kill of the parent and for the container's end.
/// 3. *In the hold.* Whoever kills by number, or a group, needs the same lock, and so does whoever ends the
///    container: that lock is inside the commit. A kill of the parent alone, from outside the family, may
///    come after the commit's look. Then it came after the fork.
/// 4. *Afterwards.* The child is known, in the container, and will run. A kill of a group or of the container
///    finds both.
fn sys_fork<S: Sys>(cx: &mut Cx<'_, S>, parent: &Relative<S>) -> Result<u32, Early>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    let family = parent.family;
    // All that can fail, with no lock held.
    let relation = Vacant::new(&mut cx.at)?;
    let place = Vacant::new(&mut cx.at)?;
    let number = family.known.with(&mut cx.at, |known, _| {
        known.last += 1;
        known.last
    });
    let files = parent.files.with(&mut cx.at, |files, _| files.0.clone());
    let role = Relative {
        family,
        number,
        signals: Locked::new(Signals::default()),
        children: Gate::new(Children(Map::new())),
        files: Locked::new(Files(files)),
    };
    let role = Ref::new(&mut cx.at, &family.processes, role)?;
    let process = role.clone();
    let thread = Ref::new(&mut cx.at, &family.threads, Its { process })?;
    let roles = Roles {
        process: as_dyn!(role.clone(), dyn ProcessRole<S>),
        thread: as_dyn!(thread, dyn ThreadRole<S>),
    };
    let ready = cx.fork(roles, |_| Goes::Too, |regs| regs.answer(0))?;
    // One hold, and nothing in it can fail but the commit's two looks. Whoever returns early drops the rest.
    family.known.with(&mut cx.at, |known, at| {
        let Forked { process, thread } = ready.commit(at, |at| {
            match parent.signals.with(at, |signals, _| signals.0) {
                true => Err(Early::Again),
                false => Ok(()),
            }
        })?;
        parent.children.with(at, |children, _| {
            children.0.insert(place, number, Life::Lives)
        });
        let new = Relation {
            process,
            thread,
            role,
            parent: parent.number,
        };
        known.all.insert(relation, number, new);
        Ok(number)
    })
}

/// The launch makes the first process, and its own thread makes it known.
fn load<S: Sys>(cx: &mut Cx<'_, S>, role: &Ref<Relative<S>>) -> Result<(), StartError> {
    let relation = Vacant::new(&mut cx.at)?;
    let new = Relation {
        process: cx.process().clone(),
        thread: cx.thread().clone(),
        role: role.clone(),
        parent: 0,
    };
    let family = role.family;
    family.known.with(&mut cx.at, |known, _| {
        known.all.insert(relation, role.number, new)
    });
    Ok(())
}

/// The exit. The core has let go of the space already. No step needs memory, and none can wait.
fn ending<S: Sys>(this: &Relative<S>, last: &mut LastOut<'_, S>, end: End) {
    // First the files, with all that this leaves behind. So whoever hears of the end finds them closed.
    drop(this.files.with(&mut last.at(), |files, _| files.0.take()));
    drain_here::<S>(&mut last.at());
    this.family.known.with(&mut last.at(), |known, at| {
        let heir = known.all.get(&FIRST).filter(|_| this.number != FIRST);
        let heir = heir.map(|first| first.role.clone());
        // One gate after the other, because both have one level. The lock around them keeps others out.
        loop {
            let child = this.children.with(at, |children, _| {
                let number = *children.0.starting_at(&0)?.0;
                let (place, life) = children.0.take(&number)?;
                Some((number, place, life))
            });
            let Some((number, place, life)) = child else {
                break;
            };
            match (&heir, life) {
                (Some(heir), _) => {
                    if let Some(relation) = known.all.get_mut(&number) {
                        relation.parent = FIRST
                    }
                    // If it's over already, this grants the first one's wait.
                    heir.children
                        .with(at, |children, _| children.0.insert(place, number, life));
                }
                // The first one ends, and nobody will ever wait for this one.
                (None, Life::Over(_)) => drop(known.all.remove(&number)),
                (None, Life::Lives) => {}
            }
        }
        let parent = known.all.get(&this.number).map(|relation| relation.parent);
        let parent = parent.and_then(|parent| known.all.get(&parent));
        match parent {
            // This grants the parent's wait. It may even run before this one has gone.
            Some(parent) => parent.role.children.with(at, |children, _| {
                if let Some(life) = children.0.get_mut(&this.number) {
                    *life = Life::Over(end)
                }
            }),
            None => drop(known.all.remove(&this.number)),
        }
    })
}
/// `wait4`. A child's end grants it, or a signal ends it.
fn sys_wait<S: Sys>(
    cx: &mut Cx<'_, S>,
    parent: &Relative<S>,
    whom: Whom,
) -> Result<(u32, End), Early> {
    let until = Until {
        accept: Alerts::NONE.with(SIGNAL),
        ..Until::default()
    };
    match parent.children.wait(&mut cx.at, &cx.me, whom, until)? {
        Child::Over(number, end) => {
            // Only now may somebody else get the number. The grant couldn't do that: it held a later lock.
            let family = parent.family;
            drop(
                family
                    .known
                    .with(&mut cx.at, |known, _| known.all.remove(&number)),
            );
            Ok((number, end))
        }
        Child::Nobody => Err(Early::Refused(Refusal::NoChild)),
    }
}

/// SIGKILL for one process, by its number.
fn sys_kill<S: Sys>(cx: &mut Cx<'_, S>, family: &Family<S>, to: u32) -> Result<(), Early> {
    family.known.with(&mut cx.at, |known, at| {
        let to = known.all.get(&to);
        let to = to.ok_or(Early::Refused(Refusal::NoChild))?;
        to.process.end(at, Kill::Asked);
        Ok(())
    })
}
/// A signal for everybody. A fork that has yet to commit sees it, and nobody misses a child that has.
fn signal_all<S: Sys>(cx: &mut Cx<'_, S>, family: &Family<S>) {
    family.known.with(&mut cx.at, |known, at| {
        for (_, one) in each(&known.all) {
            one.role.signals.with(at, |signals, at| {
                signals.0 = true;
                one.thread.post(at, SIGNAL)
            })
        }
    })
}
/// The embedder, or a program that has launched another, ends all of it and waits. A member may be forking.
fn stop_and_wait<S: Sys>(cx: &mut Cx<'_, S>, process: &Process<S>) -> Result<End, Ended> {
    let container = process.container().clone();
    container.end(&mut cx.at, Kill::Asked);
    container.empty(&mut cx.at, &cx.me, Until::default())
}
/// The same by the number of its first process. A container ends under no lock, so the hold only finds it.
fn stop_by_number<S: Sys>(at: &mut At<'_, Top>, family: &Family<S>, number: u32) {
    let container = family.known.with(at, |known, _| {
        let first = known.all.get(&number)?;
        Some(first.process.container().clone())
    });
    if let Some(container) = container {
        container.end(at, Kill::Asked)
    }
}

#[expect(clippy::disallowed_methods, reason = "no call of Linux comes this way")]
fn range_of(at: u64, len: usize) -> Option<UserRange> {
    UserRange::new(at, len)
}
/// `execve`, with what it puts into the new space cut down to one page. `NoMemory` means two things here. If the
/// new space has none, the call fails and the old program goes on. If a page of the old one has none, it ends.
fn sys_exec<S: Sys>(cx: &mut Cx<'_, S>, words: UserRange) -> Result<(), Early> {
    let new = Space::new(&mut cx.at)?;
    let rights = Rights {
        write: true,
        execute: false,
    };
    let stack = NewMapping {
        rights: Some(rights),
        mark: Mark::default(),
        what: Mapped::Private(None),
    };
    let me = &cx.me;
    let stack = new.change(&mut cx.at, me, |all, at| {
        let range = all.gap(at, me, Pages(1)).ok_or(MapError::NoMemory)?;
        all.map(at, me, range, stack).map(|()| range.start)
    })?;
    let mut copy = [0; 256];
    let copy = copy.get_mut(..words.len()).ok_or(NoMemory)?;
    let copy = Racy::of(copy);
    let from = Transfer::new(&cx.space, words).get(&mut cx.at, &cx.me, &copy);
    from.map_err(|why| match why {
        AccessError::Killed(_) => Early::Dying,
        AccessError::NoMemory => Early::OutOfMemory,
        AccessError::Fault { .. } => Early::Refused(Refusal::BadAddress),
    })?;
    let to = range_of(stack.get(), words.len()).ok_or(NoMemory)?;
    let to = Transfer::new(&new, to).put(&mut cx.at, &cx.me, &copy);
    to.map_err(|why| match why {
        AccessError::Killed(_) => Early::Dying,
        AccessError::NoMemory => Early::Refused(Refusal::NoMemory),
        AccessError::Fault { .. } => unreachable!("it was mapped just now"),
    })?;
    let top = UserVa::new(stack.get() + PAGE as u64).ok_or(NoMemory)?;
    // Nothing has changed so far. From here on nothing fails, but for a kill.
    let sole = cx.narrow()?;
    let old = cx.commit_space(&sole, new);
    *cx.regs() = UserRegs::start(stack, top);
    cx.begin_extra();
    cx.reopen(sole);
    old.release(&mut cx.at, &cx.me);
    Ok(())
}

/// What the personality keeps for each thread. Every call begins here, so this is all that a call can start from.
struct Its<S: Sys> {
    process: Ref<Relative<S>>,
}
impl<S: Sys> Pooled for Its<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Pooled for Relative<S> {
    /// A child that was never committed comes here too. Here its number would go back.
    fn last(&mut self, at: &mut At<'_, Drain>) {
        self.family.known.with(at, |_, _| ())
    }
}
impl<S: Sys> ThreadRole<S> for Its<S>
where
    <S::A as Arch>::Regs: ToyRegs,
{
    fn load(&self, cx: &mut Cx<'_, S>, _: &Bytes<S>) -> Result<(), StartError> {
        load(cx, &self.process)
    }
    fn syscall(&self, cx: &mut Cx<'_, S>, _: u16) {
        let [call, a, b] = cx.regs().call();
        let answer = match call {
            0 => sys_fork(cx, &self.process).map(u64::from),
            1 => sys_wait(cx, &self.process, Whom::Any).map(|(number, _)| number.into()),
            2 => sys_wait(cx, &self.process, Whom::One(a as u32)).map(|(_, end)| end.code.into()),
            3 => sys_kill(cx, self.process.family, a as u32).map(|()| 0),
            4 => range_of(a, b as usize)
                .ok_or(Early::Refused(Refusal::BadAddress))
                .and_then(|words| sys_exec(cx, words))
                .map(|()| 0),
            5 => {
                cx.give_way();
                Ok(0)
            }
            // A long loop.
            6 => (0..a)
                .try_for_each(|_| cx.breathe())
                .map_err(Early::from)
                .map(|()| 0),
            _ => {
                signal_all(cx, self.process.family);
                Ok(0)
            }
        };
        match answer {
            Ok(n) => cx.regs().answer(n),
            Err(Early::Refused(why)) => cx.regs().answer(u64::MAX - why as u64),
            Err(Early::OutOfMemory) => cx.process().end(&mut cx.at, Kill::OutOfMemory),
            Err(Early::Again | Early::Dying) => {}
        }
    }
    fn trouble(&self, cx: &mut Cx<'_, S>, _: Trouble) {
        cx.end_process(End {
            how: How::Faulted,
            code: 0,
        })
    }
    /// The alert only says that there is something to look at.
    fn attention(&self, cx: &mut Cx<'_, S>, _: Alerts) {
        if self
            .process
            .signals
            .with(&mut cx.at, |signals, _| signals.0)
        {
            cx.end_process(End {
                how: How::Killed,
                code: 1,
            })
        }
    }
    fn ending(&self, _: &mut Exiting<'_, S>) {}
}
impl<S: Sys> ProcessRole<S> for Relative<S> {
    fn ending(&self, last: &mut LastOut<'_, S>, end: End) {
        ending(self, last, end)
    }
    fn ask(&self, _: &mut At<'_, Top>, _: Ask) {}
    fn oom_weight(&self) -> u8 {
        1
    }
    fn audit(&self, _: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        Ok(())
    }
    fn describe(&self, out: &mut StallReport) {
        // A report that is full has no room to say so.
        let _ = write!(out, "process {}", self.number);
    }
}

/// What `carrick-kernel`'s own container does, with nothing hidden.
struct Crowd<S: Sys> {
    census: Gate<Census<S>, ContainerL, S>,
}
impl<S: Sys> Pooled for Crowd<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
struct Census<S: Sys> {
    all: Map<ThreadId, Ref<Process<S>>, S>,
    first: Option<ThreadId>,
    end: Option<End>,
}
impl<S: Sys> State for Census<S> {
    type Shared = ();
    type Want = ();
    type Got = End;
    const NAME: &'static str = "the last process";
    fn ready(&self, _: &(), (): &()) -> bool {
        self.end.is_some() && self.all.starting_at(&ThreadId(0)).is_none()
    }
    fn take(&mut self, _: &(), (): &()) -> End {
        self.end.expect("`ready` said so")
    }
}
impl<S: Sys> Crowd<S> {
    /// In the commit's hold.
    fn join<H: Level>(
        &self,
        at: &mut At<'_, H>,
        parent: &Word<S>,
        place: Vacant<ThreadId, Ref<Process<S>>, S>,
        (id, process): (ThreadId, Ref<Process<S>>),
    ) -> Result<(), Killed> {
        self.census.with(at, |census, _| {
            parent.alive()?;
            census.all.insert(place, id, process);
            Ok(())
        })
    }
    fn end<H: Level>(&self, at: &mut At<'_, H>, why: Kill) {
        self.census.with(at, |census, at| {
            let mut next = census.all.starting_at(&ThreadId(0));
            while let Some((id, process)) = next {
                process.end(at, why);
                next = census.all.starting_at(&ThreadId(id.0 + 1))
            }
        })
    }
    /// The last act of a process.
    fn leave(&self, at: &mut At<'_, Top>, id: ThreadId, end: End) {
        let process = self.census.with(at, |census, _| {
            if census.first == Some(id) {
                census.end = Some(end)
            }
            census.all.remove(&id)
        });
        drop(process)
    }
}
/// What a job does: it waits for the last one, as an object.
struct Report<S: Sys> {
    crowd: Ref<Crowd<S>>,
    empty: Node<Census<S>, ContainerL, S>,
}
impl<S: Sys> Pooled for Report<S> {
    fn last(&mut self, _: &mut At<'_, Drain>) {}
}
impl<S: Sys> Report<S> {
    fn follow(this: &Ref<Self>, at: &mut At<'_, Top>) {
        let census = &this.crowd.census;
        census.enrol(at, this, |report: &Self| &report.empty, ())
    }
}
impl<S: Sys> Observer<Census<S>> for Report<S> {
    type Ref = Ref<Self>;
    fn granted(_: &Ref<Self>, _: &mut At<'_, Drain>, end: End) {
        println!("{end:?}")
    }
}

/// The compiler builds a function that something points at, and with it every lock order inside.
#[test]
fn trace_3_builds_in_full() {
    let _: fn(&mut Cx<'_, Fake>, &Ref<Relative<Fake>>) -> _ = load::<Fake>;
    // All of the calls, the fork and `execve` among them.
    let _: fn(&Its<Fake>, &mut Cx<'_, Fake>, u16) = Its::<Fake>::syscall;
    let _: fn(&Its<Fake>, &mut Cx<'_, Fake>, Alerts) = Its::<Fake>::attention;
    let _: fn(&Relative<Fake>, &mut LastOut<'_, Fake>, End) = ending::<Fake>;
    let _: fn(&mut Relative<Fake>, &mut At<'_, Drain>) = Relative::<Fake>::last;
    let _: fn(&mut Cx<'_, Fake>, &Process<Fake>) -> _ = stop_and_wait::<Fake>;
    let _: fn(&mut At<'_, Top>, &Family<Fake>, u32) = stop_by_number::<Fake>;
    let _: fn(&Crowd<Fake>, &mut At<'_, FamilyL>, &Word<Fake>, _, _) -> _ = Crowd::join::<FamilyL>;
    let _: fn(&Crowd<Fake>, &mut At<'_, SignalsL>, Kill) = Crowd::end::<SignalsL>;
    let _: fn(&Crowd<Fake>, &mut At<'_, Top>, ThreadId, End) = Crowd::leave;
    let _: fn(&Ref<Report<Fake>>, &mut At<'_, Top>) = Report::follow;
    let _: fn(&Ref<Report<Fake>>, &mut At<'_, Drain>, End) = Report::granted;
}
