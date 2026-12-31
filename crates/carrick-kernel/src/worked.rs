//! How long threads have worked, and for whom.
//!
//! A thread gets a CPU and leaves it in a hold of the run queue's lock. When it leaves, the clock is read in that hold. If it were read
//! before, the CPU could wait for the lock with an old reading, somebody else could ask meanwhile, and the sum would go back after that.
//! When it gets one, the look that the CPU has just taken for its alarm will do. So a switch looks at the clock no more often than it would
//! without all this. That look is a little early if the CPU had to wait for the lock, and as early as the host likes if it took the CPU away
//! in between. If somebody has woken the thread meanwhile, the end of its sleep counts as work (#5776). No sum goes back for that, and no
//! moment counts twice, because a thread never gets a CPU before it has left its last one.
//!
//! A process has one sum. It grows when one of its threads leaves a CPU, and whoever asks adds those that run just now. So a thread
//! that ends is never missed, and never counted twice.
#![deny(clippy::todo)]
#![expect(
    clippy::disallowed_types,
    reason = "a share's partner is a reader with the run queue's lock. The only writer is the thread itself, on its CPU. What was shown of a \
              thread has two partners: that thread, and whoever has the lock"
)]
use crate::{CpuSet, bells::Goals};
use carrick_arch::Pages;
use carrick_sync::AtomU64;
use carrick_wire::{CpuId, Ticks, check, must, wrong};
use core::{
    cell::Cell,
    ptr::NonNull,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

/// How long a thread or a process has had a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Used {
    /// Its own instructions.
    pub program: Ticks,
    /// What the kernel did for it.
    pub kernel: Ticks,
}
impl Used {
    const NOTHING: Used = Used {
        program: Ticks(0),
        kernel: Ticks(0),
    };
    pub fn all(self) -> Ticks {
        more(self.program, self.kernel)
    }
    /// So much now, and neither half is less than what was shown before.
    fn no_less_than(shown: Used, all: Ticks, program: Ticks) -> Used {
        let all = if wrong!(TheSumGoesBack) {
            all
        } else {
            all.max(shown.all())
        };
        let most = between(shown.kernel, all);
        let program = if wrong!(TheProgramsShareGoesBack) {
            program.min(all)
        } else {
            program.max(shown.program).min(most)
        };
        Used {
            program,
            kernel: between(program, all),
        }
    }
}
/// A count of what happened to somebody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HowOften(pub u64);
impl HowOften {
    const NEVER: HowOften = HowOften(0);
    fn and(self, more: HowOften) -> HowOften {
        HowOften(self.0.saturating_add(more.0))
    }
    fn since(self, before: HowOften) -> HowOften {
        HowOften(self.0.saturating_sub(before.0))
    }
}
/// How often a thread or the threads of a process have lost their CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    /// It had to wait for something. If that came before it slept, nothing is counted.
    pub slept: HowOften,
    /// Somebody else got the CPU: its slice was over, or it gave way.
    pub gave_way: HowOften,
}
impl Switches {
    const NONE: Switches = Switches {
        slept: HowOften::NEVER,
        gave_way: HowOften::NEVER,
    };
    fn and(self, leaves: Leaves) -> Switches {
        let once = HowOften(1);
        match leaves {
            Leaves::ToSleep => Switches {
                slept: self.slept.and(once),
                ..self
            },
            Leaves::ForAnother if wrong!(ALostCpuIsASleep) => Switches {
                slept: self.slept.and(once),
                ..self
            },
            Leaves::ForAnother => Switches {
                gave_way: self.gave_way.and(once),
                ..self
            },
            Leaves::ForGood => self,
        }
    }
    fn without_the_last_sleep(self) -> Switches {
        Switches {
            slept: self.slept.since(HowOften(1)),
            ..self
        }
    }
}
/// Why a thread leaves its CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Leaves {
    ToSleep,
    ForAnother,
    ForGood,
}
/// All that is counted of a thread or a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub time: Used,
    /// Pages that the program touched, and that the kernel had to bring.
    pub faults: HowOften,
    pub switches: Switches,
}
impl Usage {
    const NOTHING: Usage = Usage {
        time: Used::NOTHING,
        faults: HowOften::NEVER,
        switches: Switches::NONE,
    };
}
/// All that a process has used, or several of them together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spent {
    pub usage: Usage,
    /// The most memory that one of them had at one time.
    pub most: Pages,
}
impl Spent {
    pub const NOTHING: Spent = Spent {
        usage: Usage::NOTHING,
        most: Pages(0),
    };
    /// What both have used. They may have had their memory one after the other, so that isn't added up.
    pub fn and(self, other: Spent) -> Spent {
        let (one, two) = (self.usage, other.usage);
        let (Pages(its), Pages(others)) = (self.most, other.most);
        Spent {
            usage: Usage {
                time: Used {
                    program: more(one.time.program, two.time.program),
                    kernel: more(one.time.kernel, two.time.kernel),
                },
                faults: one.faults.and(two.faults),
                switches: Switches {
                    slept: one.switches.slept.and(two.switches.slept),
                    gave_way: one.switches.gave_way.and(two.switches.gave_way),
                },
            },
            most: if wrong!(PeaksAreAddedUp) {
                Pages(its.saturating_add(others))
            } else {
                Pages(its.max(others))
            },
        }
    }
}
fn more(sum: Ticks, by: Ticks) -> Ticks {
    Ticks(sum.0.saturating_add(by.0))
}
/// From one look at the clock to a later one, which may have been on another CPU. On some hosts the counter of one CPU is behind another's
/// by a few dozen ticks: `docs/linux.md`. Then no time has passed. A test build stops if it's more than that, for then somebody has mixed up
/// two looks.
fn between(earlier: Ticks, later: Ticks) -> Ticks {
    /// More than any host has shown.
    const APART: u64 = 1000;
    if cfg!(debug_assertions) {
        let apart = earlier.0.saturating_sub(later.0);
        check(
            apart <= APART,
            "TIME: a look at the clock is far behind an earlier one",
        )
    }
    Ticks(later.0.saturating_sub(earlier.0))
}

/// How much of a thread's time was its program's, and how often that needed a page. One word says each, so another CPU never reads half of
/// a change. The thread itself writes them, the first at each way in and out of the kernel.
pub(crate) struct Share<U: AtomU64> {
    stands: U,
    faults: U,
}
#[derive(Clone, Copy)]
enum Stands {
    /// The program doesn't run, and has had so much until now.
    InKernel(Ticks),
    /// It runs. It would have had so much if it had done so since this moment, without a pause.
    InProgram(Ticks),
}
impl Stands {
    /// The lowest bit says which of the two it is. A counter that runs a billion times a second reaches the highest after 292 years.
    const RUNS: u64 = 1;
    /// Bare: the word as it's kept.
    fn word(self) -> u64 {
        match self {
            Stands::InKernel(Ticks(sum)) => sum << 1,
            Stands::InProgram(Ticks(since)) => since << 1 | Stands::RUNS,
        }
    }
    /// Bare: the word as it's kept.
    fn of(word: u64) -> Stands {
        let ticks = Ticks(word >> 1);
        if word & Stands::RUNS == 0 || wrong!(OnlyTrapsCount) {
            Stands::InKernel(ticks)
        } else {
            Stands::InProgram(ticks)
        }
    }
    fn program(self, now: Ticks) -> Ticks {
        match self {
            Stands::InKernel(sum) => sum,
            Stands::InProgram(since) => between(since, now),
        }
    }
}
impl<U: AtomU64> Share<U> {
    pub(crate) fn new() -> Self {
        Share {
            stands: U::new(Stands::InKernel(Ticks(0)).word()),
            faults: U::new(0),
        }
    }
    /// Relaxed: nobody goes by anything else that the thread has written before.
    fn stands(&self) -> Stands {
        Stands::of(self.stands.load(Relaxed))
    }
    /// The program goes on. Only the thread itself says so.
    pub(crate) fn goes_in(&self, now: Ticks) {
        let sum = self.stands().program(now);
        let since = between(sum, now);
        self.stands.store(Stands::InProgram(since).word(), Relaxed)
    }
    /// Something has stopped the program.
    pub(crate) fn comes_out(&self, now: Ticks) {
        let sum = self.stands().program(now);
        self.stands.store(Stands::InKernel(sum).word(), Relaxed)
    }
    /// The program has got a page that it had touched. Only the thread itself says so.
    pub(crate) fn has_got_a_page(&self) {
        let HowOften(now) = self.faults().and(HowOften(1));
        self.faults.store(now, Relaxed)
    }
    fn faults(&self) -> HowOften {
        HowOften(self.faults.load(Relaxed))
    }
}

/// What a process has used. Only the run queue's lock changes it, and whoever has that may read it.
pub(crate) struct Account {
    all: Cell<Ticks>,
    program: Cell<Ticks>,
    faults: Cell<HowOften>,
    switches: Cell<Switches>,
    /// What was last said. The program's share is read beside the thread that changes it, so it may be off by a moment. And the CPU
    /// that asked last may be ahead of the one that asks now. This keeps either half from going back.
    shown: Cell<Usage>,
    /// Its last thread has said what the process has used, and nothing counts after that. That is what was last said. So its clock stands still
    /// from there on, and never shows more than its parent hears.
    is_closed: Cell<bool>,
    /// Where its threads run just now.
    on: Cell<CpuSet>,
    /// When somebody wants to hear how much it has used.
    pub(crate) goals: Goals,
}
// SAFETY: the run queue's lock hands it on. Nobody touches it without that.
unsafe impl Sync for Account {}
impl Account {
    pub(crate) const fn new() -> Account {
        Account {
            all: Cell::new(Ticks(0)),
            program: Cell::new(Ticks(0)),
            faults: Cell::new(HowOften::NEVER),
            switches: Cell::new(Switches::NONE),
            shown: Cell::new(Usage::NOTHING),
            is_closed: Cell::new(false),
            on: Cell::new(CpuSet::EMPTY),
            goals: Goals::none(),
        }
    }
    pub(crate) fn on(&self) -> CpuSet {
        self.on.get()
    }
    /// `runs` are its threads that have a CPU: [`on`](Account::on) says where.
    pub(crate) fn usage<'s>(
        &self,
        runs: impl Iterator<Item = &'s Worked>,
        clock: impl Fn() -> Ticks,
    ) -> Usage {
        if self.is_closed.get() {
            return self.shown.get();
        }
        let (mut all, mut program) = (self.all.get(), self.program.get());
        let mut faults = self.faults.get();
        for worked in runs {
            let part = worked.not_told(&clock);
            all = more(all, part.time.all());
            program = more(program, part.time.program);
            faults = faults.and(part.faults)
        }
        let shown = self.shown.get();
        let time = Used::no_less_than(shown.time, all, program);
        let mut switches = self.switches.get();
        // Somebody may just have been about to sleep, and didn't.
        if !wrong!(TheCountGoesBack) {
            switches.slept = switches.slept.max(shown.switches.slept)
        }
        let usage = Usage {
            time,
            faults,
            switches,
        };
        self.shown.set(usage);
        usage
    }
    /// It has used so much, and no more from now on.
    pub(crate) fn closes(&self, last: Usage) {
        if !wrong!(AClockGoesOnAfterTheLastCount) {
            self.shown.set(last);
            self.is_closed.set(true)
        }
    }
    /// One of its threads has left a CPU, and this is what it did there.
    fn hears(&self, part: Usage, leaves: Leaves) {
        self.all.set(more(self.all.get(), part.time.all()));
        self.program
            .set(more(self.program.get(), part.time.program));
        if !wrong!(AFaultIsLost) {
            self.faults.set(self.faults.get().and(part.faults))
        }
        self.switches.set(self.switches.get().and(leaves))
    }
}

/// Whose time it is that a thread takes.
#[derive(Clone, Copy)]
struct Whose {
    account: NonNull<Account>,
    share: NonNull<Share<AtomicU64>>,
}
/// Since when a thread has a CPU, and which.
#[derive(Clone, Copy)]
struct Stay {
    on: CpuId,
    since: Ticks,
}
/// The scheduler's part of what a thread has used. It is in its seat, and belongs to whoever has the run queue's lock. The thread that runs
/// may read its own: nobody takes its CPU away in the middle of the kernel.
pub(crate) struct Worked {
    /// `None` for the kernel's own threads.
    whose: Cell<Option<Whose>>,
    stay: Cell<Option<Stay>>,
    /// In all the stays that are over, and how much of that the program had. The process has been told of all this.
    all: Cell<Ticks>,
    program: Cell<Ticks>,
    faults: Cell<HowOften>,
    switches: Cell<Switches>,
    /// When it last had no CPU any more.
    left: Cell<Ticks>,
    /// What was said of its time. The thread itself asks without the lock, so this is no cell.
    shown: Shown<AtomicU64>,
}
/// What was said of a thread's time, so that no later answer is less. Two CPUs may answer at one moment: the thread's own, and one that
/// has the run queue's lock. Each word only ever rises, whoever comes last.
///
/// The sum never goes back, and never says more than there was. Of its two halves that holds for answers that come one after the other. If
/// two come at one moment, one CPU may still have read that the program runs, and the next answer splits the sum as it can.
pub(crate) struct Shown<U: AtomU64> {
    all: U,
    program: U,
    kernel: U,
}
impl Shown<AtomicU64> {
    const fn nothing_yet() -> Self {
        Shown {
            all: AtomicU64::new(0),
            program: AtomicU64::new(0),
            kernel: AtomicU64::new(0),
        }
    }
}
impl<U: AtomU64> Shown<U> {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        let [all, program, kernel] = [(); 3].map(|()| U::new(0));
        Shown {
            all,
            program,
            kernel,
        }
    }
    /// So much now, or what was said before.
    ///
    /// Relaxed: whoever has heard an answer from a thread, and asks after that, finds each word as it was then or later.
    pub(crate) fn no_less(&self, now: Used) -> Used {
        let before = |word: &U| Ticks(word.load(Relaxed));
        let all = now.all().max(before(&self.all));
        let most = Ticks(all.0.saturating_sub(before(&self.kernel).0));
        let program = now.program.max(before(&self.program)).min(most);
        let time = Used {
            program,
            kernel: between(program, all),
        };
        if !wrong!(AThreadsSumGoesBack) {
            rises_to(&self.all, all);
            rises_to(&self.program, time.program);
            rises_to(&self.kernel, time.kernel)
        }
        time
    }
}
/// The word is no less than this from now on. If it changes meanwhile, it has risen, so this ends.
fn rises_to<U: AtomU64>(word: &U, Ticks(to): Ticks) {
    let mut now = word.load(Relaxed);
    if wrong!(TheLastAnswerCounts) {
        return word.store(to.max(now), Relaxed);
    }
    while now < to {
        match word.cas(now, to, Relaxed, Relaxed) {
            Ok(_) => return,
            Err(later) => now = later,
        }
    }
}
impl Worked {
    pub(crate) const fn new() -> Worked {
        Worked {
            whose: Cell::new(None),
            stay: Cell::new(None),
            all: Cell::new(Ticks(0)),
            program: Cell::new(Ticks(0)),
            faults: Cell::new(HowOften::NEVER),
            switches: Cell::new(Switches::NONE),
            left: Cell::new(Ticks(0)),
            shown: Shown::nothing_yet(),
        }
    }
    /// Before anybody may run the thread.
    ///
    /// # Safety
    /// Both stay until the thread has left its last CPU.
    pub(crate) unsafe fn is_for(&self, account: &Account, share: &Share<AtomicU64>) {
        let (account, share) = (account.into(), share.into());
        self.whose.set(Some(Whose { account, share }))
    }
    fn account(&self) -> Option<&Account> {
        // SAFETY: `is_for`.
        self.whose
            .get()
            .map(|whose| unsafe { whose.account.as_ref() })
    }
    fn share(&self) -> Option<&Share<AtomicU64>> {
        // SAFETY: `is_for`.
        self.whose
            .get()
            .map(|whose| unsafe { whose.share.as_ref() })
    }
    /// Which CPU has the thread, from the hold in which that took it to the one in which it lets it go.
    pub(crate) fn on(&self) -> Option<CpuId> {
        self.stay.get().map(|stay| stay.on)
    }
    /// Since when it has that CPU.
    pub(crate) fn since(&self) -> Ticks {
        must(self.stay.get(), "a thread without a CPU runs").since
    }
    /// The thread has this CPU from now on.
    pub(crate) fn begins(&self, on: CpuId, now: Ticks) {
        #[cfg(carrick_planted)]
        let now = if wrong!(TimeInTheQueueCounts) && self.left.get() != Ticks(0) {
            self.left.get()
        } else {
            now
        };
        // The CPU looked at the clock and then waited for the lock. The thread may still have run elsewhere meanwhile, and that counts once.
        let since = if wrong!(TwoCpusCountOneMoment) {
            now
        } else {
            now.max(self.left.get())
        };
        let before = self.stay.replace(Some(Stay { on, since }));
        check(before.is_none(), "two CPUs have one thread");
        if let Some(account) = self.account() {
            account.on.set(account.on.get().with(on))
        }
    }
    /// It has none any more, and its process hears how long it had one. Whoever is woken had none either: that tells nothing.
    pub(crate) fn ends(&self, leaves: Leaves, clock: impl Fn() -> Ticks) {
        let Some(stay) = self.stay.get() else {
            #[cfg(carrick_planted)]
            if wrong!(SleepCounts) && self.left.get() != Ticks(0) {
                let slept = between(self.left.get(), clock());
                if let Some(account) = self.account() {
                    account.all.set(more(account.all.get(), slept))
                }
            }
            return;
        };
        let part = self.not_told(clock);
        self.stay.set(None);
        self.left.set(more(stay.since, part.time.all()));
        self.all.set(more(self.all.get(), part.time.all()));
        self.program
            .set(more(self.program.get(), part.time.program));
        self.faults.set(self.faults.get().and(part.faults));
        self.switches.set(self.switches.get().and(leaves));
        let Some(account) = self.account() else {
            return;
        };
        account.on.set(account.on.get().without(stay.on));
        if !wrong!(AStayIsForgotten) {
            account.hears(part, leaves)
        }
    }
    /// It was about to sleep, and had left its CPU for that. What it waits for came first, so it goes on there.
    pub(crate) fn didnt_sleep(&self) {
        if wrong!(NoSleepIsASleep) {
            return;
        }
        let take_back = |all: &Cell<Switches>| all.set(all.get().without_the_last_sleep());
        take_back(&self.switches);
        if let Some(account) = self.account() {
            take_back(&account.switches)
        }
    }
    /// What its process hasn't heard of yet. The word comes before the clock: then the clock is no earlier than what the word says.
    fn not_told(&self, clock: impl Fn() -> Ticks) -> Usage {
        let nobodys = (Stands::InKernel(Ticks(0)), HowOften::NEVER);
        let share = self.share().map(|share| (share.stands(), share.faults()));
        let (stands, faults) = share.unwrap_or(nobodys);
        let stay = must(self.stay.get(), "a thread without a CPU works");
        let now = clock();
        let all = between(stay.since, now);
        let program = between(self.program.get(), stands.program(now)).min(all);
        Usage {
            time: Used {
                program,
                kernel: between(program, all),
            },
            faults: faults.since(self.faults.get()),
            switches: Switches::NONE,
        }
    }
    /// All that the thread has used. Whoever asks has the run queue's lock, or is the thread itself. If it has the lock, the thread may be on
    /// another CPU, or on none.
    pub(crate) fn usage(&self, clock: impl Fn() -> Ticks) -> Usage {
        let runs = self.stay.get().is_some();
        let part = runs.then(|| self.not_told(clock));
        let part = part.unwrap_or(Usage::NOTHING);
        let program = more(self.program.get(), part.time.program);
        let all = more(self.all.get(), part.time.all());
        let time = self.shown.no_less(Used {
            program,
            kernel: between(program, all),
        });
        Usage {
            time,
            faults: self.faults.get().and(part.faults),
            switches: self.switches.get(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sched::{Joins, RunQueue, Seat};

    /// The threads of one process, each on a CPU of its own, and a clock that goes on only by hand. A [`RunQueue`] doesn't lock itself, and
    /// there is only one of us.
    struct World {
        queue: RunQueue,
        now: Cell<Ticks>,
        account: &'static Account,
        threads: Vec<(&'static Seat, &'static Share<AtomicU64>)>,
    }
    fn for_ever<T>(it: T) -> &'static T {
        Box::leak(Box::new(it))
    }
    impl World {
        fn new(threads: u32) -> World {
            let account = for_ever(Account::new());
            let thread = |n| {
                let (seat, share) = (for_ever(Seat::saved(1u64 << n)), for_ever(Share::new()));
                // SAFETY: both stay for ever.
                unsafe { seat.worked().is_for(account, share) };
                (seat, share)
            };
            World {
                queue: RunQueue::new(threads),
                now: Cell::new(Ticks(0)),
                account,
                threads: (0..threads).map(thread).collect(),
            }
        }
        fn at(&self, now: u64) -> &Self {
            self.now.set(Ticks(now));
            self
        }
        fn is_ready(&mut self, n: usize, now: u64) {
            self.at(now);
            let seat = self.threads[n].0.into();
            let clock = || self.now.get();
            // SAFETY: there are no CPUs here, and it stays for ever.
            unsafe { self.queue.put_at(seat, Joins::AtTheEnd, clock) };
        }
        fn is_taken(&mut self, n: usize, now: u64) {
            self.at(now);
            let taken = self.queue.take(CpuId(n as u32), self.now.get());
            assert_eq!(taken, Some(self.threads[n].0.into()), "who is ready")
        }
        /// It sleeps or ends.
        fn leaves(&mut self, n: usize, now: u64) {
            self.at(now);
            self.queue
                .lets_go(self.threads[n].0, Leaves::ToSleep, || self.now.get())
        }
        fn used(&self, now: u64) -> Used {
            self.at(now);
            self.queue.usage(self.account, || self.now.get()).time
        }
        #[track_caller]
        fn has_worked(&self, now: u64, ticks: u64, what: &str) {
            assert_eq!(self.used(now).all(), Ticks(ticks), "{what}")
        }
    }
    fn used(program: u64, kernel: u64) -> Used {
        Used {
            program: Ticks(program),
            kernel: Ticks(kernel),
        }
    }

    #[test]
    fn whoever_waits_for_a_cpu_doesnt_work() {
        let mut world = World::new(1);
        world.is_ready(0, 10);
        world.has_worked(20, 0, "before its first turn");
        world.is_taken(0, 30);
        world.has_worked(35, 5, "in its first turn");
        // Its slice is over, and somebody else has one.
        world.is_ready(0, 50);
        world.is_taken(0, 90);
        world.leaves(0, 100);
        world.has_worked(1000, 30, "after two turns, and a while in the queue");
    }
    /// Whoever is woken has no CPU, and comes into the queue all the same. And one that wanted to sleep and didn't keeps its CPU. What that
    /// one did between the two looks at the clock was for nobody.
    #[test]
    fn whoever_sleeps_doesnt_work() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 30);
        world.leaves(0, 50);
        world.has_worked(400, 20, "a thread that is asleep");
        world.is_ready(0, 500);
        world.is_taken(0, 600);
        world.leaves(0, 610);
        world.at(613);
        let clock = || Ticks(613);
        (world.queue).goes_on(world.threads[0].0, CpuId(0), clock());
        world.leaves(0, 620);
        world.has_worked(1000, 37, "a thread that has slept once");
    }
    /// A CPU looks at the clock and waits for the lock. Another one still runs the thread then, and lets it go. No moment counts twice.
    /// Which CPUs these are makes no difference here.
    #[test]
    fn a_turn_begins_after_the_one_before() {
        let mut world = World::new(2);
        world.is_ready(0, 0);
        world.is_taken(0, 10);
        world.is_ready(0, 50);
        world.at(40);
        let taken = world.queue.take(CpuId(0), Ticks(40));
        assert_eq!(taken, Some(world.threads[0].0.into()));
        world.leaves(0, 60);
        world.has_worked(100, 50, "from its first turn to its last one");
    }
    #[test]
    fn a_program_that_never_calls_has_worked() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 100);
        let share = world.threads[0].1;
        share.goes_in(Ticks(110));
        assert_eq!(world.used(1_000), used(890, 10), "it computes");
        // It may lose its CPU only in the kernel. The interrupt takes it there.
        share.comes_out(Ticks(1_100));
        world.is_ready(0, 1_105);
        assert_eq!(world.used(5_000), used(990, 15), "its slice is over");
        world.is_taken(0, 6_000);
        share.goes_in(Ticks(6_001));
        assert_eq!(world.used(6_011), used(1_000, 16), "in its next turn");
    }
    #[test]
    fn a_process_has_what_its_threads_had() {
        let mut world = World::new(4);
        for n in 0..4 {
            world.is_ready(n, 0);
            world.is_taken(n, 1000 * n as u64 + 1000);
        }
        for n in 0..3 {
            world.leaves(n, 5000)
        }
        world.has_worked(5000, 4000 + 3000 + 2000 + 1000, "three have gone");
        world.has_worked(5007, 10_007, "one still works");
    }
    /// Eight CPUs, and three of them run a thread of this process.
    #[test]
    fn whoever_asks_looks_only_where_it_runs() {
        let mut world = World::new(8);
        for n in 0..8 {
            world.is_ready(n, 0);
            world.is_taken(n, 10);
        }
        for n in [0, 2, 3, 5, 7] {
            world.leaves(n, 20)
        }
        let looks = Cell::new(0);
        let clock = || {
            looks.set(looks.get() + 1);
            Ticks(30)
        };
        let all = world.queue.usage(world.account, clock).time.all();
        assert_eq!(all, Ticks(5 * 10 + 3 * 20), "all that it has worked");
        assert_eq!(looks.get(), 3, "looks at the clock");
    }
    /// One CPU reads that a program runs. Before it looks at the clock, that one is in the kernel, on another CPU. So the program seems to have
    /// had a bit more than it had. Nobody hears less of it later, and the sum of both halves is right all the time.
    #[test]
    fn neither_half_ever_goes_back() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 0);
        let share = world.threads[0].1;
        share.goes_in(Ticks(0));
        let clock = || {
            share.comes_out(Ticks(100));
            Ticks(150)
        };
        let first = world.queue.usage(world.account, clock).time;
        assert_eq!(first, used(150, 0), "it has read that the program runs");
        assert_eq!(
            world.used(160),
            used(150, 10),
            "the program's half went back"
        );
        assert_eq!(world.used(300), used(150, 150), "it was 50 ahead");
        share.goes_in(Ticks(300));
        assert_eq!(world.used(400), used(200, 200), "it goes on");
    }
    /// The counter of one CPU is a little ahead of another's, as on some hosts.
    #[test]
    fn a_cpu_whose_clock_is_behind() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 100);
        world.has_worked(40, 0, "it was taken later than now");
        world.has_worked(150, 50, "the CPU that is ahead asks");
        world.has_worked(130, 50, "the one that is behind asks after it");
        world.leaves(0, 200);
        world.has_worked(140, 100, "in the end only its own CPU counts");
    }
    /// Its last thread says what the process has used, and then still runs for a while.
    #[test]
    fn nothing_counts_after_the_last_count() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 100);
        let last = world.queue.closes(world.account, || Ticks(150));
        assert_eq!(last.time.all(), Ticks(50), "the last count");
        world.has_worked(180, 50, "while its last thread still runs");
        world.leaves(0, 200);
        world.has_worked(300, 50, "once that has gone");
    }
    /// Another thread of its process asks from a CPU that is ahead, and then it asks itself.
    #[test]
    fn a_threads_sum_stays_too() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 100);
        let its = |now: u64| world.threads[0].0.worked().usage(|| Ticks(now)).time.all();
        assert_eq!(its(150), Ticks(50), "the CPU that is ahead");
        assert_eq!(its(130), Ticks(50), "a thread's sum went back");
        world.leaves(0, 200);
        let its = world.threads[0].0.worked().usage(|| Ticks(300));
        assert_eq!(its.time.all(), Ticks(100), "while it sleeps");
    }
    /// Its slice ends, it sleeps, and it ends. The last one is nothing that a process is told of.
    #[test]
    fn each_switch_has_its_reason() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 10);
        world.is_ready(0, 20);
        world.is_taken(0, 30);
        world.leaves(0, 40);
        world.is_ready(0, 50);
        world.is_taken(0, 60);
        let one_of_each = Switches {
            slept: HowOften(1),
            gave_way: HowOften(1),
        };
        let clock = || Ticks(70);
        let its_own = world.threads[0].0.worked().usage(clock);
        assert_eq!(its_own.switches, one_of_each, "one of each, for itself");
        let seat = world.threads[0].0;
        world.queue.lets_go(seat, Leaves::ForGood, clock);
        let all = world.queue.usage(world.account, clock);
        assert_eq!(all.switches, one_of_each, "one of each, once it has gone");
    }
    #[test]
    fn whoever_didnt_sleep_isnt_counted() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 10);
        world.leaves(0, 20);
        let clock = || Ticks(30);
        let seat = world.threads[0].0;
        world.queue.goes_on(seat, CpuId(0), clock());
        let its_own = seat.worked().usage(clock);
        assert_eq!(its_own.switches, Switches::NONE, "nobody has slept");
        let all = world.queue.usage(world.account, clock);
        assert_eq!(all.switches, Switches::NONE, "nobody has slept");
    }
    /// Somebody asks while a thread is about to sleep, and hears of one sleep. It didn't sleep, but the count never goes back.
    #[test]
    fn a_count_that_was_shown_stays() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 10);
        world.leaves(0, 20);
        let clock = || Ticks(30);
        let slept = |world: &World| world.queue.usage(world.account, clock).switches.slept;
        assert_eq!(slept(&world), HowOften(1), "it's about to sleep");
        world.queue.goes_on(world.threads[0].0, CpuId(0), clock());
        assert_eq!(slept(&world), HowOften(1), "a count went back");
    }
    #[test]
    fn a_fault_counts_before_its_thread_leaves_and_after() {
        let mut world = World::new(1);
        world.is_ready(0, 0);
        world.is_taken(0, 10);
        let clock = || Ticks(30);
        let faults = |world: &World| world.queue.usage(world.account, clock).faults;
        world.threads[0].1.has_got_a_page();
        assert_eq!(faults(&world), HowOften(1), "while it runs");
        world.leaves(0, 20);
        assert_eq!(faults(&world), HowOften(1), "while it sleeps");
        world.is_ready(0, 25);
        world.is_taken(0, 26);
        world.threads[0].1.has_got_a_page();
        assert_eq!(faults(&world), HowOften(2), "in its next turn");
    }
}
