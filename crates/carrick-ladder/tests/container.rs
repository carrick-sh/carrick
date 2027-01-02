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
    Allowed, Bytes, Goes, Held, Mapped, Mark, NewMapping, PageNr, Pool, Pooled, Ref, Source, Space,
    Sys, TakeError, Tally, Walk, as_dyn,
};
use carrick_sync::{
    Alerts, At, Drain, FamilyL, Gate, Killed, Law, Level, Locked, ObjectL, State, Top, Until,
};
use carrick_wire::{End, How, News, PersonalityName, Request, StartError};
use std::{
    hint::spin_loop,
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
/// What the container of whoever asks uses.
fn uses_now<S: Sys>(cx: &mut Cx<'_, S>) -> Pages {
    let tally = cx.process().container().tally().clone();
    Walk::over_all(&mut cx.at.lend()).found(&tally)
}
/// The pages of a thread's stack in the kernel.
const STACK: usize = 4;
/// What the kernel's heap may take or give back beside a program's memory.
const SMALL: isize = 4;
/// How many frames the container of whoever asks uses, and how many are out in the whole machine.
fn looks<S: Sys>(cx: &mut Cx<'_, S>) -> [isize; 2] {
    drain_here::<S>(&mut cx.at.lend());
    let frames = &S::memory().frames;
    // A page in a CPU's pocket is nobody's.
    let free = loop {
        if let Some(free) = frames.free_without_pockets(&mut cx.at.lend()) {
            break free;
        }
        spin_loop()
    };
    let out = frames.all().0 - free.0;
    let Pages(uses) = uses_now(cx);
    [uses, out].map(usize::cast_signed)
}
/// The container uses as many frames more than when this `begins` as are out, and so many more that count `twice`. Returns how many are out.
fn agrees<S: Sys>(cx: &mut Cx<'_, S>, begins: [isize; 2], twice: usize, what: &str) -> isize {
    let now = looks::<S>(cx);
    let [uses, out] = [0, 1].map(|n| now[n] - begins[n]);
    let differ = uses - out - twice.cast_signed();
    assert!(
        differ.abs() <= SMALL,
        "{what}: it uses {uses} more, {twice} of them count twice, and {out} are out"
    );
    out
}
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
    /// The first one too. It compares that with the frames that are really out.
    Compares,
    /// The same for shared memory.
    Shares,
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
    ) -> Result<Roles<S>, TakeError> {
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
    ) -> Result<(), TakeError> {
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
    fn hands_over(&'static self, cx: &mut Cx<'_, S>) -> Result<(), TakeError> {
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
                payload: Bytes::new(&mut cx.at, &[n as u8])?.share(&mut cx.at)?,
                stdio: [None, None, None],
                image: None,
                most_threads: None,
            };
            drop(cx.kernel().launch(&mut cx.at, CROWDED, ender)?)
        }
        self.sleeps(cx);
        drop(self.crowd.with(&mut cx.at, |crowd, _| crowd.0.take()));
        Ok(())
    }
    /// Nobody else runs before it has ended: it has the only CPU, and never sleeps.
    fn counts(&'static self, cx: &mut Cx<'_, S>) {
        let uses = uses_now::<S>;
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
        // With a list, three more page tables, and the pages.
        want += 10 + 1 + 3;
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

        for _ in 0..10 {
            self.has_a_child(cx, Does::Sleeps, None)
                .expect("there is memory");
            // A stack, the first table, and the list with the ten pages. Both have them until one lets go of them.
            want += STACK + 1 + 1 + 10
        }
        assert_eq!(
            uses(cx),
            Pages(want),
            "children that have what their parent has"
        );

        let others = Tally::<S>::new(&mut cx.at).expect("there is memory");
        let another = Space::new_for(&mut cx.at, &others).expect("there is memory");
        assert_eq!(uses(cx), Pages(want), "another container has a memory");
        let ours = cx.process().container().tally().clone();
        let walk = Walk::over_all(&mut cx.at.lend());
        let both = [&ours, &others].map(|tally| walk.found(tally));
        assert_eq!(both, [Pages(want), Pages(1)], "one walk finds both");
        let mut held = Held::nothing(ours.clone());
        held.more(Pages(1));
        assert_eq!(walk.found(&ours), Pages(want), "it says the same as before");
        drop((held, walk));
        drop((another, others, ours));

        let mut held = Held::nothing(cx.process().container().tally().clone());
        held.more(Pages(2));
        assert_eq!(uses(cx), Pages(want + 2), "what somebody holds for it");
        held.fewer(Pages(1));
        assert_eq!(uses(cx), Pages(want + 1), "one of the two is left");
        drop(held);
        assert_eq!(uses(cx), Pages(want), "nobody holds anything any more");

        let gone = (cx.space).change(&mut cx.at, &cx.me, |all, at| all.unmap(at, &cx.me, pages));
        gone.expect("it's mapped");
        // Its ten pages, their list and three tables. The children have theirs still.
        want -= 10 + 1 + 3;
        assert_eq!(uses(cx), Pages(want), "the pages and their tables are gone")
    }
    /// Many pages come and go in all the ways that leave them without an entry, and each time as many frames come and go. Nobody else runs
    /// before it has ended.
    fn compares(&'static self, cx: &mut Cx<'_, S>) {
        const MANY: usize = 1000;
        let begins = looks::<S>(cx);
        let agree = |cx: &mut Cx<'_, S>, twice, what| agrees::<S>(cx, begins, twice, what);
        let start = UserVa::new(2 * TWO_MIB).expect("a user address");
        let pages = VaRange {
            start,
            pages: Pages(MANY),
        };
        let may = Rights {
            write: true,
            execute: false,
        };
        let new = NewMapping {
            rights: Some(may),
            mark: Mark(0),
            what: Mapped::Private(None),
        };
        let mapped = (cx.space).change(&mut cx.at, &cx.me, |all, at| {
            all.map(at, &cx.me, pages, new)
        });
        mapped.expect("there is room");
        // From the last one down: a fork takes back what came along with another one and is still zeros.
        for page in (0..MANY as u64).rev() {
            let page = UserVa::new(start.get() + page * PAGE as u64).expect("a user address");
            let done = (cx.space).resolve(&mut cx.at, &cx.me, page, Access::Write);
            done.expect("it may be written");
        }
        let had = agree(cx, 0, "pages that it has touched");
        assert!(had >= MANY.cast_signed(), "it has touched {MANY}: {had}");

        for rights in [None, Some(may)] {
            let changed = (cx.space).change(&mut cx.at, &cx.me, |all, at| {
                let allows = Allowed {
                    rights,
                    mark: Mark(0),
                };
                all.protect(at, &cx.me, pages, |_| Some(allows))
            });
            changed.expect("it's mapped");
            assert_eq!(
                agree(cx, 0, "pages with other rights"),
                had,
                "its rights are {rights:?}"
            )
        }

        self.has_a_child(cx, Does::Sleeps, None)
            .expect("there is memory");
        // And two lists.
        let twice = MANY + 2;
        agree(cx, twice, "a child has them too");
        // Its parent may write to them again, and so gets one of its own.
        (cx.space)
            .resolve(&mut cx.at, &cx.me, start, Access::Write)
            .expect("it may be written");
        agree(cx, twice - 2, "one of them is another one now");
        self.has_a_child(cx, Does::Sleeps, None)
            .expect("there is memory");
        agree(cx, 2 * twice - 2, "a second child");

        let gone = (cx.space).change(&mut cx.at, &cx.me, |all, at| all.unmap(at, &cx.me, pages));
        gone.expect("it's mapped");
        let left = agree(cx, twice - 2, "only the children have them");
        assert!(left >= had, "none of them has come back: {left}")
    }
    /// Shared memory has its pages for as long as anybody has a part of it mapped, and each counts once, whoever has touched it. Nobody else
    /// runs before this has ended.
    fn shares(&'static self, cx: &mut Cx<'_, S>) {
        const MANY: usize = 1000;
        const CHILDREN: usize = 10;
        /// One page in each 2 MiB, which has a list in the object and one in the space.
        const PARTS: usize = 20;
        let begins = looks::<S>(cx);
        let start = UserVa::new(2 * TWO_MIB).expect("a user address");
        let pages = VaRange {
            start,
            pages: Pages(MANY),
        };
        let but_one = VaRange {
            start,
            pages: Pages(MANY - 1),
        };
        let may = Rights {
            write: true,
            execute: false,
        };
        // And it touches one page of so many each.
        let map = |cx: &mut Cx<'_, S>, pages: VaRange, each: usize| {
            let mapped = (cx.space).change(&mut cx.at, &cx.me, |all, at| {
                let source = Source {
                    object: all.zeros(at, pages.pages)?,
                    first: PageNr(0),
                    most: may,
                    keeps: None,
                };
                let new = NewMapping {
                    rights: Some(may),
                    mark: Mark(0),
                    what: Mapped::Shared(source),
                };
                all.map(at, &cx.me, pages, new)
            });
            mapped.expect("there is room");
            for page in (0..pages.pages.0).step_by(each) {
                let page = UserVa::new(start.get() + (page * PAGE) as u64).expect("a user address");
                let done = (cx.space).resolve(&mut cx.at, &cx.me, page, Access::Write);
                done.expect("it may be written");
            }
        };
        let unmap = |cx: &mut Cx<'_, S>, part: VaRange| {
            let gone = (cx.space).change(&mut cx.at, &cx.me, |all, at| all.unmap(at, &cx.me, part));
            gone.expect("it's mapped")
        };
        let agree = |cx: &mut Cx<'_, S>, twice, what| agrees::<S>(cx, begins, twice, what);

        let Pages(size) = cx.space.holds();
        map(cx, pages, 1);
        let had = agree(cx, 0, "shared memory that it has touched");
        assert!(had >= MANY.cast_signed(), "it has touched {MANY}: {had}");
        assert!(
            cx.space.holds().0 >= size + MANY,
            "a memory's own size has all that it names"
        );
        unmap(cx, but_one);
        let left = agree(cx, 0, "all but one page of it is unmapped");
        assert!(left >= MANY.cast_signed(), "it has gone: {left}");
        unmap(cx, pages);
        let left = agree(cx, 0, "the last mapping has gone");
        assert!(left <= SMALL, "some of it stays: {left}");

        let far = VaRange {
            start,
            pages: Pages(PARTS * 512),
        };
        map(cx, far, 512);
        agree(cx, 0, "a page in each part of it");
        unmap(cx, far);
        agree(cx, 0, "those have gone too");

        map(cx, pages, 1);
        let alone = uses_now(cx).0;
        for n in 1..=CHILDREN {
            self.has_a_child(cx, Does::Sleeps, None)
                .expect("there is memory");
            // Each has a stack, its first table and a count on two lists.
            let want = Pages(alone + n * (STACK + 1 + 2));
            assert_eq!(uses_now(cx), want, "{n} children share it");
        }
        unmap(cx, pages);
        let Pages(left) = uses_now(cx);
        assert!(
            left >= MANY,
            "only children have it, and none has touched it: {left}"
        );
        assert_eq!(
            cx.space.holds(),
            Pages(size),
            "a memory is as large as before"
        )
    }
    fn sleeps(&self, cx: &mut Cx<'_, S>) {
        let end = self.never.wait(&mut cx.at, &cx.me, (), Until::default());
        assert!(end.is_err(), "it never comes")
    }
}
impl<S: Sys> Named for Crowded<S> {
    const NAME: PersonalityName = CROWDED;
}
impl<S: Sys> Personality<S> for Crowded<S> {
    fn admit(
        &'static self,
        at: &mut At<'_, Top>,
        what: &Launch<S>,
    ) -> Result<Roles<S>, StartError> {
        let ender = what.payload.first();
        let ender = ender.map(|n| match ENDERS.get(usize::from(*n)) {
            Some((why, _)) => Does::Ends(*why),
            None if usize::from(*n) == ENDERS.len() => Does::Counts,
            None if usize::from(*n) == ENDERS.len() + 1 => Does::Compares,
            None => Does::Shares,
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
    fn load(&self, cx: &mut Cx<'_, S>, payload: &Bytes<S>) -> Result<(), StartError> {
        let Some(n) = payload.first() else {
            return match self.does {
                Does::HandsOver => load_code(cx, &code(&[Step::Load(HERE)])),
                Does::Gathers
                | Does::Leaves
                | Does::Sleeps
                | Does::Counts
                | Does::Compares
                | Does::Shares
                | Does::Ends(_) => Ok(()),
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
            Does::Compares => {
                self.all.compares(cx);
                cx.end_process(End {
                    how: How::Exited,
                    code: 0,
                })
            }
            Does::Shares => {
                self.all.shares(cx);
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

/// What a container uses goes up and down with its pages, their lists, page tables, stacks and pipes. A memory that two programs share
/// counts once.
#[test]
fn a_container_knows_how_much_it_uses() {
    alone("a_container_knows_how_much_it_uses", || {
        the_first_one_looks(ENDERS.len())
    })
}
/// A page counts for as long as somebody holds it: also without rights, and also if only a child has it still.
#[test]
fn a_page_counts_until_its_frame_comes_back() {
    alone("a_page_counts_until_its_frame_comes_back", || {
        the_first_one_looks(ENDERS.len() + 1)
    })
}
/// Shared memory counts once, however many have touched it, and until its last mapping has gone, whoever has that.
#[test]
fn shared_memory_counts_once() {
    alone("shared_memory_counts_once", || {
        the_first_one_looks(ENDERS.len() + 2)
    })
}
/// The first process has the only CPU, and looks at what its container uses.
fn the_first_one_looks(does: usize) {
    let mut host = boot_with(1, 64 << 20, |record, cpu| {
        run::<FakeCpu>(record, cpu, |kinds, at| kinds.add(at, Crowded::new()))
    });
    host.stop_the_clock();
    let mut slow = Slow::new(PAGE);
    launch_as(&mut host, CROWDED, 1, [0; 3], &[does as u8]);
    slow.serve(&mut host, |_, _| ());
    let end = End {
        how: How::Exited,
        code: 0,
    };
    assert_eq!(slow.news, [(1, News::Loaded), (1, News::Ended(end))]);
    stop(host)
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
