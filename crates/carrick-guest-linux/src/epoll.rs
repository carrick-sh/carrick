//! Sets of descriptors that somebody waits for: epoll(7). [`carrick_kernel::lookout`] has the set itself, its line, and who waits. Here is what
//! Linux makes of that: what an entry is called, what a program asks for and hears, and its errors.
//!
//! **An entry is about an open file, and is called by it and by the number that it was added with.** So the same file is there twice under two
//! numbers. If one of them is closed, its entry stays for as long as another number stands for the file, and nobody can take it out. epoll(7)
//! says so under "Questions and answers", and `epoll_numbers` is real Linux's record.
//!
//! **An entry never keeps the file open.** It holds what is behind it ([`Side`]), and the file's end takes it out ([`Watchers`]).
use crate::{
    CpuOf, LengthOf, LinuxRegs, Place, PlaceOrNull,
    args::{NotCopied, NotYet, RoomForEvents, not_copied},
    arguments,
    counter::{Counter, ToSee},
    descriptors::{OpenFile, What},
    eventfd, files,
    linux::{Early, LinuxThread},
    pipe::Side,
    polls::{HowLong, InAStop, One, Rounds, Slept, Waits, in_rounds, rests},
    signal,
};
use carrick_arch::{Arch, PAGE};
use carrick_kernel::{
    AllIdle, Cx, Finding, Kinds,
    lookout::{
        self, After, Asked, Awaits, Entry, Kind, Lookout, Lookouts, NotAdded, NotThere, Nth,
        Onlookers, Saw, There, Way,
    },
    pipe::{Counts, Seen},
    shape::Refused,
    shown::{Shown, Wants, Watching},
};
use carrick_linux_abi::{
    Access, Answer, CloseOnExec, Cpu, EpollAsks, EpollChange, EpollEvents, EpollFlags, EpollSize,
    Errno, Event, EventRecord, Fd, Patience, PollEvent, PollEvents, ReadyCount, SignalSet,
    TellsAgain, Word,
};
use carrick_mem::{Nr, Ref, Sys, TakeError, Transfer};
use carrick_sync::{
    At, Current, Drain, Law, Level, Locked, Node, ObjectL, Top, Until, Watch, WatchL,
};
use carrick_wire::{must, sent, wrong};
use core::{ops::ControlFlow, pin::pin};

/// What Linux's sets are made of.
pub(crate) enum Sets {}
/// An entry's name. The descriptor's number alone may stand for another file by now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key {
    file: Nr,
    fd: Fd,
}
/// What comes back for an entry: what the program has asked for, and its own number.
#[derive(Clone, Copy)]
pub(crate) struct Its {
    counts: PollEvents,
    data: Word,
}
/// What is watched.
pub(crate) struct Watched<S: Sys> {
    behind: Behind<S>,
    /// `EPOLLEXCLUSIVE`. Nobody can change what is asked for it.
    exclusive: bool,
}
/// What an entry holds of a file. It keeps none open.
enum Behind<S: Sys> {
    /// One end of a pipe. It has one gate for all that its side sees.
    Pipe(Side<S>),
    /// An eventfd. It has a gate for whoever reads, and one for whoever writes.
    Counter(Ref<Counter<S>>),
    /// Another set. **What it shows is all that anybody knows of it here,** because the lists of two sets have the same lock level.
    Set(Ref<Lookout<Sets, S>>),
}
/// What a set can say.
fn of_a_set() -> PollEvents {
    PollEvent::IN.with(PollEvent::RDNORM)
}
/// Which of an eventfd's gates that is.
fn side_of(gate: Nth) -> ToSee {
    match gate {
        Nth::First => ToSee::Something,
        Nth::Second => ToSee::Room,
    }
}
/// The places of an entry. It uses those of its own sort.
pub(crate) struct Places<S: Sys> {
    pipe: Node<Seen, ObjectL, S>,
    first: Node<Shown<There>, ObjectL, S>,
    second: Node<Shown<There>, ObjectL, S>,
}
impl<S: Sys> Default for Places<S> {
    fn default() -> Self {
        Places {
            pipe: Node::default(),
            first: Node::default(),
            second: Node::default(),
        }
    }
}
impl<S: Sys> Places<S> {
    fn nth(&self, gate: Nth) -> &Node<Shown<There>, ObjectL, S> {
        match gate {
            Nth::First => &self.first,
            Nth::Second => &self.second,
        }
    }
}
impl<S: Sys> Kind<S> for Sets {
    type Key = Key;
    type Data = Its;
    type Signs = PollEvents;
    type Thing = Watched<S>;
}
impl<S: Sys> lookout::Thing<Sets, S> for Watched<S> {
    type Places = Places<S>;
    fn lookout(&self) -> Option<&Ref<Lookout<Sets, S>>> {
        match &self.behind {
            Behind::Set(inner) => Some(inner),
            Behind::Pipe(_) | Behind::Counter(_) => None,
        }
    }
    /// At an eventfd's gate there is only one thing that can count.
    type Counts = Counts;
    fn counts(&self, gate: Nth, signs: PollEvents) -> Option<Counts> {
        match (&self.behind, gate) {
            (Behind::Pipe(side), Nth::First) => side.counts(signs),
            (Behind::Pipe(_), Nth::Second) => None,
            (Behind::Counter(_), gate) => {
                let sign = eventfd::sign(side_of(gate));
                let counts = signs.has(sign) || wrong!(WhatNobodyAskedForIsLookedAt);
                counts.then_some(Counts::All)
            }
            (Behind::Set(_), Nth::First) => {
                (of_a_set().only(signs) != PollEvents::NONE).then_some(Counts::All)
            }
            (Behind::Set(_), Nth::Second) => None,
        }
    }
    fn looks(&self, gate: Nth, at: &mut At<'_, WatchL>, counts: Counts) -> Saw<PollEvents> {
        match &self.behind {
            Behind::Pipe(side) => side.looks(at, counts),
            Behind::Counter(counter) => {
                let of = side_of(gate);
                let read = counter.reads(at, of);
                let sight = Watching::looks(counter.watching(of), at, read, There::Something);
                let signs = match sight.there {
                    There::Something => PollEvents::NONE.with(eventfd::sign(of)),
                    There::Nothing => PollEvents::NONE,
                };
                Saw { sight, signs }
            }
            Behind::Set(inner) => {
                let sight = inner.watching.reads(at).sight(There::Something);
                let signs = match sight.there {
                    There::Something => of_a_set(),
                    There::Nothing => PollEvents::NONE,
                };
                Saw { sight, signs }
            }
        }
    }
    fn enrols(
        entry: &Ref<Entry<Sets, S>>,
        gate: Nth,
        at: &mut At<'_, WatchL>,
        counts: Counts,
        until: Awaits,
    ) {
        type E<S> = Entry<Sets, S>;
        fn pipe<S: Sys>(entry: &E<S>) -> &Node<Seen, ObjectL, S> {
            &entry.places.pipe
        }
        fn first<S: Sys>(entry: &E<S>) -> &Node<Shown<There>, ObjectL, S> {
            entry.places.nth(Nth::First)
        }
        fn second<S: Sys>(entry: &E<S>) -> &Node<Shown<There>, ObjectL, S> {
            entry.places.nth(Nth::Second)
        }
        match &entry.thing.behind {
            Behind::Pipe(side) => side.enrol::<E<S>>(at, entry, pipe, (counts, until)),
            Behind::Counter(counter) => {
                let counts = There::Something;
                let wants = Wants { counts, until };
                let at_a_gate = match gate {
                    Nth::First => first,
                    Nth::Second => second,
                };
                (counter.watching(side_of(gate))).enrol::<_, E<S>>(at, entry, at_a_gate, wants)
            }
            Behind::Set(inner) => {
                let counts = There::Something;
                let wants = Wants { counts, until };
                (inner.watching).enrol::<_, E<S>>(at, entry, first, wants)
            }
        }
    }
    fn withdraws(entry: &Entry<Sets, S>, gate: Nth, at: &mut At<'_, WatchL>) {
        match (&entry.thing.behind, gate) {
            (Behind::Pipe(side), Nth::First) => side.withdraw(at, &entry.places.pipe),
            (Behind::Pipe(_), Nth::Second) => {}
            (Behind::Counter(counter), gate) => {
                (counter.watching(side_of(gate))).withdraw(at, entry.places.nth(gate))
            }
            (Behind::Set(inner), Nth::First) => inner.watching.withdraw(at, &entry.places.first),
            (Behind::Set(_), Nth::Second) => {}
        }
    }
    fn audits(entry: &Entry<Sets, S>, gate: Nth, idle: &mut AllIdle<'_, S>) -> Result<(), Finding> {
        match (&entry.thing.behind, gate) {
            (Behind::Pipe(side), Nth::First) => side.audit(idle, &entry.places.pipe),
            (Behind::Pipe(_), Nth::Second) => Ok(()),
            (Behind::Counter(counter), gate) => {
                (counter.watching(side_of(gate))).audit(idle, entry.places.nth(gate))
            }
            (Behind::Set(inner), Nth::First) => inner.watching.audit(idle, &entry.places.first),
            (Behind::Set(_), Nth::Second) => Ok(()),
        }
    }
}

/// Where all of Linux's sets come from. `most` is `max_user_watches` in epoll(7): what so many entries take is 4 % of the memory. There it is for a
/// user, and here for a container.
pub(crate) fn all_sets<S: Sys>(
    kinds: &Kinds<S>,
    at: &mut At<'_, Top>,
) -> Result<Lookouts<Sets, S>, TakeError> {
    const PART: usize = 25;
    let all = S::memory().frames.all().0;
    let most = (all.checked_div(PART)).and_then(|pages| {
        pages
            .saturating_mul(PAGE)
            .checked_div(Lookouts::<Sets, S>::EACH)
    });
    let most = must(most, "an entry takes some memory");
    Lookouts::new(at, kinds.rests(), most)
}
/// The set of an open file. It ends with that.
pub(crate) struct Set<S: Sys>(Ref<Lookout<Sets, S>>);
impl<S: Sys> Set<S> {
    /// What poll(2) finds.
    pub(crate) fn look<H: Level>(&self, at: &mut At<'_, H>) -> PollEvents {
        match self.0.looks(at) {
            There::Something => of_a_set(),
            There::Nothing => PollEvents::NONE,
        }
    }
    /// Where poll(2) waits for that. `None` if nothing of what counts ever comes.
    pub(crate) fn watch<'a>(
        &'a self,
        at: &mut At<'_, Top>,
        me: &Current<'a, S>,
        counts: PollEvents,
    ) -> Option<Watch<'a, Shown<There>, ObjectL, S>> {
        (of_a_set().only(counts) != PollEvents::NONE).then(|| self.0.watch_anyway(at, me))
    }
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        Lookout::ends(self.0.clone(), at)
    }
}

/// Who watches an open file. Most files are never watched, so it's made for the first who does.
pub(crate) struct Watchers<S: Sys>(Locked<Made<S>, ObjectL, S>);
struct Made<S: Sys>(Option<Ref<Onlookers<Sets, S>>>);
impl<S: Sys> Law for Made<S> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
impl<S: Sys> Default for Watchers<S> {
    fn default() -> Self {
        Watchers(Locked::new(Made(None)))
    }
}
impl<S: Sys> Watchers<S> {
    /// `None` if nobody has ever watched it.
    fn now<H: Level>(&self, at: &mut At<'_, H>) -> Option<Ref<Onlookers<Sets, S>>> {
        self.0.with(at, |Made(made), _| made.clone())
    }
    fn or_new(
        &self,
        at: &mut At<'_, Top>,
        from: &'static Lookouts<Sets, S>,
    ) -> Result<Ref<Onlookers<Sets, S>>, TakeError> {
        if let Some(made) = self.now(at) {
            return Ok(made);
        }
        // If another thread is faster, this one goes after the hold.
        let mut new = Some(Onlookers::new(at, from)?);
        Ok(self.0.with(at, |Made(made), _| {
            let one = made.take().or_else(|| new.take());
            *made = one;
            must(made.clone(), "it was made or has just come")
        }))
    }
    /// The file is closed, and nobody can watch it any more.
    pub(crate) fn close(&self, at: &mut At<'_, Drain>) {
        if let Some(made) = self.0.with(at, |Made(made), _| made.take())
            && !wrong!(AClosedFileIsStillWatched)
        {
            Onlookers::ends(made, at)
        }
    }
}

arguments! {
    pub(crate) struct EpollCreateArgs {
        size: EpollSize | EINVAL,
    }
    pub(crate) struct EpollCreate1Args {
        flags: EpollFlags | EINVAL,
    }
}
/// epoll_create(2). Only x86-64 has it.
pub(crate) fn epoll_create<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: EpollCreateArgs,
) -> Result<Fd, Early> {
    args.size.read()?;
    new(cx, me, CloseOnExec(false))
}
/// epoll_create1(2). Linux's order: the flags (EINVAL), and then whether a descriptor is free (EMFILE).
pub(crate) fn epoll_create1<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: EpollCreate1Args,
) -> Result<Fd, Early> {
    let flags = args.flags.read()?;
    new(cx, me, flags.closes())
}
fn new<S: Sys>(cx: &mut Cx<'_, S>, me: &LinuxThread<S>, closes: CloseOnExec) -> Result<Fd, Early> {
    let linux = me.process.linux;
    let by = cx.process().container().tally().clone();
    let set = Set(Lookout::new(&mut cx.at, &linux.sets, by)?);
    let file = OpenFile::new(What::Set(set), Access::Both);
    let file = Ref::new(&mut cx.at, &linux.files, file)?;
    let numbers = files::from(cx, me, Fd::STDIN);
    let open = &me.process.files.open;
    Ok(open.open(&mut cx.at, file, numbers, closes)?)
}

arguments! {
    pub(crate) struct EpollCtlArgs<C: Cpu> {
        set: Fd | EBADF,
        change: EpollChange | EINVAL,
        file: Fd | EBADF,
        event: Place<C::Event>,
    }
}
/// epoll_ctl(2). Linux's order: the event (EFAULT, also for a change that there isn't), the set's number and then the file's (EBADF), whether
/// anybody can watch the file (EPERM), whether the set is one (EINVAL), and the change.
pub(crate) fn epoll_ctl<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: EpollCtlArgs<CpuOf<S>>,
) -> Result<(), Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let change = args.change.read();
    let event = if EpollChange::reads_an_event(change.ok()) {
        Some(args.event.read().get(cx)?)
    } else {
        None
    };
    let open = &me.process.files.open;
    let set = open.get(&mut cx.at, args.set.read()?)?;
    let fd = args.file.read()?;
    let file = open.get(&mut cx.at, fd)?;
    let behind = watchable(&file)?;
    let What::Set(Set(of)) = set.what() else {
        return Err(Errno::EINVAL.into());
    };
    if core::ptr::eq(&*set, &*file) {
        return Err(Errno::EINVAL.into());
    }
    let change = change?;
    let asked = match event {
        Some(event) => Some((event.events().asks(change)?, event.data())),
        None => None,
    };
    let behind = behind?;
    // epoll_ctl(2) says so, and it comes before what the shape says *(record: `epoll_shape`)*.
    if let (Behind::Set(_), Some((asks, _))) = (&behind, &asked)
        && asks.exclusive
        && !wrong!(ASetIsExclusiveInAnother)
    {
        return Err(Errno::EINVAL.into());
    }
    let by = if change == EpollChange::Add {
        Some(file.watchers().or_new(&mut cx.at, &me.process.linux.sets)?)
    } else {
        file.watchers().now(&mut cx.at)
    };
    // Whoever has watched nothing has nothing to change.
    let by = by.ok_or(Errno::ENOENT)?;
    let key = Key { file: by.nr, fd };
    let done = Lookout::in_turn(of, &mut cx.at, &cx.me, |turn, at| match asked {
        None => Ok(turn.removes(at, key)?),
        Some((asks, data)) if change == EpollChange::Add => {
            let exclusive = asks.exclusive;
            let watched = Watched { behind, exclusive };
            let added = turn.adds(at, key, (watched, &by), asked_for(asks, data));
            Ok(added.map(drop)?)
        }
        Some((asks, data)) => {
            let is_exclusive = |entry: Ref<Entry<Sets, S>>| entry.thing.exclusive;
            if turn.entry(at, key).is_some_and(is_exclusive) && !wrong!(WhatIsExclusiveChanges) {
                return Err(Errno::EINVAL.into());
            }
            Ok(turn.asks_anew(at, key, asked_for(asks, data))?)
        }
    });
    done.map_err(|why| signal::NotYet::from(why).without_a_signal())?
}
fn asked_for<S: Sys>(EpollAsks { counts, again, .. }: EpollAsks, data: Word) -> Asked<Sets, S> {
    Asked {
        counts,
        data: Its { counts, data },
        after: match again {
            TellsAgain::Always => After::Stays,
            TellsAgain::OfNews => After::WaitsForNewer,
            TellsAgain::OnceAsked => After::WaitsToBeAsked,
        },
    }
}
impl From<NotThere> for Early {
    fn from(NotThere: NotThere) -> Early {
        Errno::ENOENT.into()
    }
}
impl From<NotAdded> for Early {
    fn from(why: NotAdded) -> Early {
        match why {
            NotAdded::IsThere => Errno::EEXIST.into(),
            NotAdded::TooMany => Errno::ENOSPC.into(),
            // A set that is in too many others, or holds too many, is `docs/linux.md`'s.
            NotAdded::DoesntFit(Refused::TooMany) => Errno::ENOSPC.into(),
            NotAdded::DoesntFit(Refused::ARing | Refused::TooLong) => Errno::ELOOP.into(),
            NotAdded::DoesntFit(Refused::Killed(why)) => why.into(),
            NotAdded::NoMemory => TakeError::NoMemory.into(),
            NotAdded::Killed(why) => why.into(),
        }
    }
}
/// What an entry holds of a file. The first error comes at once: nobody can watch that. The second one comes when all else is right, because nobody
/// has written yet how to watch it.
fn watchable<S: Sys>(file: &OpenFile<S>) -> Result<Result<Behind<S>, Early>, Errno> {
    match file.what() {
        What::Reading(end) => Ok(Ok(Behind::Pipe(end.side()))),
        What::Writing(end) => Ok(Ok(Behind::Pipe(end.side()))),
        What::Counter(counter) => Ok(Ok(Behind::Counter(counter.clone()))),
        What::Set(Set(inner)) => Ok(Ok(Behind::Set(inner.clone()))),
        What::Input(_) | What::Output(_) => Ok(Err(Early::Unwritten)),
        What::Null(_) | What::File(..) | What::Folder(..) => Err(Errno::EPERM),
        // As every call that does more than to name a file: `O_PATH` in open(2).
        What::Place(_) => Err(Errno::EBADF),
    }
}

arguments! {
    pub(crate) struct EpollWaitArgs<C: Cpu> {
        set: Fd | EBADF,
        events(at, room): RoomForEvents<C>,
        time: Patience,
    }
    pub(crate) struct EpollPwaitArgs<C: Cpu> {
        set: Fd | EBADF,
        events(at, room): RoomForEvents<C>,
        time: Patience,
        mask: PlaceOrNull<SignalSet>,
        mask_len: LengthOf<SignalSet>,
    }
}
/// epoll_wait(2). Only x86-64 has it.
pub(crate) fn epoll_wait<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: EpollWaitArgs<CpuOf<S>>,
) -> Result<ReadyCount, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let how_long = Waits::from_now(cx, args.time.read(), InAStop::GoesOn);
    hears(cx, me, args.events.read(), args.set.read(), how_long, None)
}
/// epoll_pwait(2). The set of signals comes first, as in `ppoll`: how long it is (EINVAL), and then where (EFAULT). Without one nobody looks at its
/// length.
pub(crate) fn epoll_pwait<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    args: EpollPwaitArgs<CpuOf<S>>,
) -> Result<ReadyCount, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    let mut meanwhile = None;
    if let Some(mask) = args.mask.read() {
        args.mask_len.read()?;
        meanwhile = Some(mask.get(cx)?)
    }
    let how_long = Waits::from_now(cx, args.time.read(), InAStop::GoesOn);
    let events = args.events.read();
    hears(cx, me, events, args.set.read(), how_long, meanwhile)
}
/// Linux's order: how much room there is (EINVAL), where it is (EFAULT, but only outside the user half), the descriptor (EBADF), and whether it's a
/// set (EINVAL). Whether the program has any memory there is asked for each event that comes.
fn hears<S: Sys>(
    cx: &mut Cx<'_, S>,
    me: &LinuxThread<S>,
    events: Result<RoomForEvents<CpuOf<S>>, Errno>,
    set: Result<Fd, Errno>,
    mut how_long: Waits,
    meanwhile: Option<SignalSet>,
) -> Result<ReadyCount, Early>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    // With no time to wait it only looks. `ppoll` would hear a signal that only the set lets through, and this doesn't (record: `epoll-signals`).
    let looks_only = how_long.how_long == HowLong::NotAtAll && !wrong!(ALookAtASetHearsASignal);
    let meanwhile = meanwhile.filter(|_| !looks_only);
    let to = events?;
    let set = me.process.files.open.get(&mut cx.at, set?)?;
    let What::Set(Set(of)) = set.what() else {
        return Err(Errno::EINVAL.into());
    };
    let found = in_rounds(cx, me, &mut OfASet { of, to }, &mut how_long, meanwhile)?;
    Ok(found.unwrap_or(ReadyCount(0)))
}
/// A call that waits for one set.
struct OfASet<'a, S: Sys, C: Cpu> {
    of: &'a Ref<Lookout<Sets, S>>,
    to: RoomForEvents<C>,
}
/// So many events, and then others may have the set's turn, and this CPU.
const A_FEW: usize = 64;
impl<S: Sys> Rounds<S> for OfASet<'_, S, CpuOf<S>>
where
    <S::A as Arch>::Regs: LinuxRegs,
{
    type Found = ReadyCount;
    /// Each event is copied out, and then it counts as told. So one without room is still there, and is the first of the next call.
    fn looks(
        &mut self,
        cx: &mut Cx<'_, S>,
        _: &LinuxThread<S>,
    ) -> Result<Option<ReadyCount>, Early> {
        let (mut to, mut way, mut told) = (self.to.again(), None, 0u32);
        let end = loop {
            let few = Lookout::in_turn(self.of, &mut cx.at, &cx.me, |turn, at| {
                // What comes into line meanwhile is for the next call, or this one might never end.
                let way: &mut Way = way.get_or_insert_with(|| turn.begins(at));
                #[cfg(carrick_planted)]
                if wrong!(EachRoundHasItsOwnEnd) {
                    *way = turn.begins(at)
                }
                for _ in 0..A_FEW {
                    let Some(here) = to.next_place() else {
                        return ControlFlow::Break(Ok(()));
                    };
                    let Some(taken) = turn.next(at, way) else {
                        return ControlFlow::Break(Ok(()));
                    };
                    let Its { counts, data } = taken.data;
                    let signs = EpollEvents::from(taken.signs.only(counts));
                    let event = Event::<CpuOf<S>>::new(signs, data);
                    if let Err(why) = sent(event, |from| {
                        Transfer::new(&cx.space, here).put(at, &cx.me, from)
                    }) {
                        if wrong!(AnEventIsLostByABadAddress) {
                            turn.settles(at, taken)
                        }
                        return ControlFlow::Break(Err(why));
                    }
                    turn.settles(at, taken);
                    told = told.saturating_add(1)
                }
                ControlFlow::Continue(())
            });
            match few.map_err(|why| signal::NotYet::from(why).without_a_signal())? {
                ControlFlow::Break(end) => break end,
                ControlFlow::Continue(()) => cx.breathe()?,
            }
        };
        match end.map_err(|why| not_copied(cx, why)) {
            Err(NotCopied::Fault) if told > 0 && !wrong!(AHoleHidesWhatWasTold) => {}
            Err(why) => return Err(why.into()),
            Ok(()) => {}
        }
        Ok((told > 0).then_some(ReadyCount(told)))
    }
    fn sleeps(
        &mut self,
        cx: &mut Cx<'_, S>,
        me: &LinuxThread<S>,
        until: (Until, &mut Waits),
        meanwhile: &mut Option<SignalSet>,
    ) -> Result<Slept, Early> {
        let Some(watch) = self.of.watch(&mut cx.at, &cx.me) else {
            return Ok(Slept::UntilSomethingCame);
        };
        let watch = pin!(watch);
        rests(cx, me, &One(watch.as_ref()), until, meanwhile)
    }
}
/// epoll_pwait2(2).
pub(crate) fn epoll_pwait2<S: Sys>(
    _: &mut Cx<'_, S>,
    _: &LinuxThread<S>,
    _: NotYet,
) -> Result<Answer, Early> {
    Err(Early::Unwritten)
}
