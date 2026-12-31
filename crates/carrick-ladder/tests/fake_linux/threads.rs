//! Several threads in one process: how they come and go, and what a wait finds at a number in their memory. `programs/two_threads.rs` asks
//! real Linux. Here a test holds a thread wherever it wants, so each order happens each time.
use super::*;
use carrick_kernel::Kinds;

const EXIT: u64 = 60;
const GETPGID: u64 = 121;
const GETSID: u64 = 124;
pub(super) const GETTID: u64 = 186;
const TKILL: u64 = 200;
pub(super) const FUTEX: u64 = 202;
pub(super) const SET_TID_ADDRESS: u64 = 218;
pub(super) const TGKILL: u64 = 234;
/// What pthread_create(3) shares: the memory, the folders, the descriptors, the actions, and the process.
pub(super) const A_THREAD: u32 = 0x1_0f00;
const ITS_OWN_POINTER: u32 = 0x8_0000;
/// Operations of futex(2), and the flag for a number that only this process means.
pub(super) const WAIT: u32 = 0;
pub(super) const WAKE: u32 = 1;
pub(super) const PRIVATELY: u32 = 128;
pub(super) const THIRD: u64 = SECOND + 8;
pub(super) const FOURTH: u64 = THIRD + 8;
pub(super) const FIFTH: u64 = FOURTH + 8;
pub(super) const SIXTH: u64 = FIFTH + 8;
pub(super) const SEVENTH: u64 = SIXTH + 8;
pub(super) const EIGHTH: u64 = SEVENTH + 8;
/// Where a second thread's number goes, and later the 0.
pub(super) const NUMBER: u32 = GIVES;
/// A number that threads sleep at, and one beside it.
pub(super) const WORD: u32 = GIVES + 0x40;
pub(super) const BESIDE: u32 = WORD + 8;

pub(super) fn futex(number: u32, operation: u32, value: u32) -> [u64; 3] {
    let time = 0;
    [
        FUTEX,
        with_a_third(number, value),
        with_a_fourth(operation, time),
    ]
}
/// The maker hears the new one's number, and the kernel puts it there. Once the thread has gone there is a 0.
pub(super) fn thread(flags: u32, number: u32, pointer: u32) -> [u64; 3] {
    let flags = A_THREAD | TELLS_PARENT | CLEARS | flags;
    // On the fake CPU nobody uses the stack.
    let stack = 0;
    [
        with_a_fifth(CLONE, pointer),
        with_a_third(flags, number),
        with_a_fourth(stack, number),
    ]
}
/// If a `clone` makes a thread: where its number goes.
pub(super) fn number_of([_, flags, _]: &[u64; 3]) -> Option<u32> {
    let is_a_thread = *flags & u64::from(A_THREAD) == u64::from(A_THREAD);
    is_a_thread.then_some((*flags >> 32) as u32)
}
/// It had this one.
pub(super) fn sleeps_until_its_gone(number: u32, had: u64) -> [u64; 3] {
    futex(number, WAIT, had as u32)
}
/// So often a `clone` that makes a thread needs memory: for its number, its signal state, who has sent what waits for it, for what Linux knows of it, its vector state,
/// its place in the process, and its record. Its stack comes last.
pub(super) const PLACES: u32 = 7;
/// As for a [fork](super::HAS_ITS_OWN).
pub(super) const HAS_ITS_OWN: u64 = 0;
pub(super) fn so_many(woken: u32) -> Answer {
    ByteCount::capped(woken as usize).into()
}
impl Family {
    /// Another thread, which gets this number.
    pub(super) fn adds(&mut self, does: Begin, id: u32, number: u32) {
        self.0.push(Step::Call(thread(0, number, 0)));
        self.back(does, id)
    }
    /// It sleeps until that thread has gone. It hasn't yet.
    pub(super) fn joins(&mut self, id: u32, number: u32) {
        self.does(futex(number, WAIT, id))
    }
    /// It makes no call until this word is there.
    pub(super) fn computes_until(&mut self, at: u64, n: u32) {
        self.0.push(Step::Load(at));
        self.0.push(Step::Until {
            back: 1,
            n: n.into(),
        })
    }
    /// Only this thread goes.
    pub(super) fn leaves(&mut self) {
        self.0.push(Step::Call([EXIT, 0, 0]))
    }
}
/// The maker is held on its way to the word where the new thread's number goes, and nobody comes to the thread's first place, though a CPU
/// is free. So the thread finds its number at its first look. It has a thread pointer of its own, and the maker's stays as it was. Once it has
/// left, its maker wakes.
#[test]
fn a_thread_has_what_its_maker_gives_it() {
    const OURS: u64 = 0x1234_5000;
    const ITS: u32 = 0x1678_9000;
    let mut all = Family::new();
    let keeps = |all: &mut Family, pointer| {
        all.0.push(Step::Kept);
        let back = all.here().0 - WRONG.0;
        all.0.push(Step::Until { back, n: pointer })
    };
    let second = all.here();
    all.comes_to(FIRST);
    all.finds_at(NUMBER.into(), 2);
    keeps(&mut all, ITS.into());
    all.is_told(GETTID, 2);
    all.is_told(GETPID, 1);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Keep(OURS));
    all.0.push(Step::Call(thread(ITS_OWN_POINTER, NUMBER, ITS)));
    all.back(second, 2);
    keeps(&mut all, OURS);
    all.is_told(GETTID, 1);
    all.joins(2, NUMBER);
    all.finds_at(NUMBER.into(), 0);
    all.ends();
    alone("threads::a_thread_has_what_its_maker_gives_it", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        for at in [NUMBER.into(), FIRST] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        let want = [u64::from(NUMBER)];
        assert_eq!(held, want, "a thread runs before its number is there");
        host.let_go(NUMBER.into());
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        stop(host)
    })
}
/// A thread leaves, and its word to clear is in a page that nobody has touched. Its CPU refuses to read there. Before the kernel hears of
/// that, another thread has touched the page, so there is nothing to repair. The CPU may miss the new page once more. But each refusal is an
/// exception, so it never does twice, and whoever sleeps at the word wakes.
#[test]
fn a_word_that_comes_after_the_cpu_has_refused_it() {
    // Behind what the file has for the far place. Nobody comes there before.
    const NEW: u64 = FAR + 16 * PAGE as u64;
    const THERE: u32 = 5;
    let mut all = Family::new();
    let leaves = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Call([SET_TID_ADDRESS, NEW, 0]));
    all.back(WRONG, 2);
    all.leaves();
    let begins = all.here();
    all.adds(leaves, 2, NUMBER);
    all.comes_to(SECOND);
    all.0.push(Step::Store(NEW, THERE.into()));
    all.does(futex(NEW as u32, WAIT, THERE));
    all.finds_at(NEW, 0);
    all.ends();

    alone(
        "threads::a_word_that_comes_after_the_cpu_has_refused_it",
        || {
            let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
            for place in [FIRST, SECOND] {
                host.hold(place)
            }
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let mut held = host.held();
            held.sort_by_key(|(_, at)| *at);
            let [(leaver, FIRST), (_, SECOND)] = held[..] else {
                panic!("each of the two is at its place: {held:?}")
            };
            host.hold_refusals(leaver);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            assert!(host.has_refused(leaver), "nobody has touched the page");
            // By now the other one has touched the page, and sleeps at the word.
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            host.let_one_refusal_pass(leaver);
            slow.serve(&mut host, |_, _| ());
            assert!(host.has_refused(leaver), "it may not see the page yet");
            host.let_one_refusal_pass(leaver);
            slow.serve(&mut host, |_, _| ());
            assert!(!host.has_refused(leaver), "the word was there");
            assert_eq!(slow.news.last(), Some(&(1, EXITED)));
            stop(host)
        },
    )
}
/// While a thread is there, its number stands for its process, and only a call that wants a process or a leader says no: credentials(7). It is
/// still there while the thread clears the word, and has gone after that.
#[test]
fn a_threads_number_goes_last() {
    let there: [([u64; 3], Answer); 4] = [
        ([KILL, 2, 0], ().into()),
        ([TGKILL, with_a_third(1, 0), 2], ().into()),
        ([SETPGID, 2, 0], Errno::EINVAL.into()),
        ([WAIT4, 2, 0], Errno::ECHILD.into()),
    ];
    let mut all = Family::new();
    let second = all.here();
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    all.comes_to(FIRST);
    for (call, answer) in there {
        all.asks(call, answer)
    }
    all.comes_to(SECOND);
    all.comes_to(THIRD);
    all.finds_at(NUMBER.into(), 0);
    all.asks([KILL, 2, 0], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(1, 0), 2], Errno::ESRCH.into());
    all.ends();
    alone("threads::a_threads_number_goes_last", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        for at in [FIRST, SECOND, THIRD] {
            host.hold(at)
        }
        // The maker comes there first, with the number.
        let word = NUMBER.into();
        host.hold(word);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, word);
        host.let_one_pass(word);
        slow.serve(&mut host, |_, _| ());
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        assert_eq!(held, [word, FIRST], "the second thread clears its word");
        for place in [FIRST, SECOND, word, THIRD] {
            host.let_go(place);
            slow.serve(&mut host, |_, _| ())
        }
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "who has the thread's number");
        stop(host)
    })
}
/// Two threads work for a second. One of them ends, and the other works for another one. So the process has worked for three.
#[test]
fn a_thread_that_has_gone_has_worked() {
    let [of_the_process, of_the_thread] = CPU_TIMES;
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(FIRST);
    all.sees(of_the_thread, [1, 0]);
    all.sees(of_the_process, [2, 0]);
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    all.comes_to(SECOND);
    all.sees(of_the_thread, [2, 0]);
    all.sees(of_the_process, [3, 0]);
    all.ends();
    alone("threads::a_thread_that_has_gone_has_worked", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for at in [FIRST, SECOND] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(host.held().len(), 2, "both work");
        for place in [FIRST, SECOND] {
            host.time_passes(Ticks(FakeCpu::HZ));
            host.let_go(place);
            slow.serve(&mut host, |_, _| ())
        }
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        stop(host)
    })
}
const GETRUSAGE: u64 = 98;
/// pthread_getcpuclockid(3): the bits of the number turned round, and three behind them for "a thread's" and "all of it".
fn clock_of(thread: u32) -> u64 {
    (!thread << 3 | 6).into()
}
const EVERYBODY: u64 = 0;
const ITSELF: u64 = 1;
/// Where getrusage(2) has its numbers, as words: whole seconds of both halves, faults, sleeps, and how often it gave way.
const SECONDS: [u64; 2] = [0, 2];
const FAULTS: u64 = 8;
const SLEPT: u64 = 16;
const GAVE_WAY: u64 = 17;
impl Family {
    fn has_used(&mut self, whose: u64, numbers: &[(u64, u64)]) {
        self.does([GETRUSAGE, whose, GIVES.into()]);
        for (which, number) in numbers {
            self.finds_at(u64::from(GIVES) + 8 * which, *number)
        }
    }
}
/// Two threads work for a second, one after the other, and the first one sleeps once. It hears of its own second and its sleep. The
/// process has both seconds, and that sleep.
#[test]
fn a_thread_hears_what_it_has_used() {
    const NOWHERE: u64 = 0x1000;
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(FIRST);
    all.has_used(ITSELF, &[(SECONDS[0], 1), (SECONDS[1], 0), (SLEPT, 0)]);
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    all.joins(2, NUMBER);
    all.comes_to(SECOND);
    let its = [(SECONDS[0], 1), (SECONDS[1], 0), (SLEPT, 1), (GAVE_WAY, 0)];
    all.has_used(ITSELF, &its);
    all.has_used(EVERYBODY, &[(SECONDS[0], 2), (SECONDS[1], 0), (SLEPT, 1)]);
    all.asks([GETRUSAGE, 2, NOWHERE], Errno::EINVAL.into());
    all.asks([GETRUSAGE, ITSELF, NOWHERE], Errno::EFAULT.into());
    all.ends();
    alone("threads::a_thread_hears_what_it_has_used", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for at in [FIRST, SECOND] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        for at in [FIRST, SECOND] {
            only_one_is_at(&host, at);
            host.time_passes(Ticks(FakeCpu::HZ));
            host.let_go(at);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// The clock goes on for a second while one thread is in the middle of its program and another one in the middle of a call. For the first
/// that was its program's time, and for the second the kernel's. The process has one of each.
#[test]
fn a_programs_second_and_the_kernels() {
    let used = |program, kernel| [(SECONDS[0], program), (SECONDS[1], kernel)];
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(FIRST);
    all.has_used(ITSELF, &used(1, 0));
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    all.comes_to(SECOND);
    all.joins(2, NUMBER);
    all.has_used(ITSELF, &used(0, 1));
    all.has_used(EVERYBODY, &used(1, 1));
    all.ends();
    alone("threads::a_programs_second_and_the_kernels", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for at in [FIRST, SECOND] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        host.hold(Host::LEAVES);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        let mut places: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        places.sort();
        assert_eq!(
            places,
            [FIRST, Host::LEAVES],
            "one computes, and one is in a call"
        );
        host.time_passes(Ticks(FakeCpu::HZ));
        for at in [Host::LEAVES, FIRST] {
            host.let_go(at);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A new thread has had no fault. Then it touches a page that nobody has touched, and that is one.
#[test]
fn a_touch_of_a_new_page_is_counted() {
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(FIRST);
    all.has_used(ITSELF, &[(FAULTS, 0)]);
    all.0.push(Step::Store(FAR, 1));
    all.has_used(ITSELF, &[(FAULTS, 1)]);
    all.0.push(Step::Store(FAR, 2));
    all.has_used(ITSELF, &[(FAULTS, 1)]);
    all.ends();
    let begins = all.here();
    all.maps([FAR as u32, PAGE as u32], 3, 0, true);
    all.adds(second, 2, NUMBER);
    all.joins(2, NUMBER);
    alone("threads::a_touch_of_a_new_page_is_counted", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        // What the kernel writes for the second is where the first waits, so that one has to sleep by then.
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A second thread has read a page that a fork had shared, and its CPU keeps the entry. The child has gone, and the first thread gets its
/// right to write back. No other CPU hears of that. So the second one's CPU refuses its write by the old entry, and for the program that is
/// a fault like any other.
#[test]
fn a_fault_by_an_old_entry_is_counted() {
    // Behind what `getrusage` writes: the first thread doesn't wait there yet when the second one asks.
    const ITS_NUMBER: u32 = GIVES + 0x100;
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let second = all.here();
    all.comes_to(SECOND);
    all.0.push(Step::Load(FAR));
    all.has_used(ITSELF, &[(FAULTS, 0)]);
    all.comes_to(THIRD);
    all.0.push(Step::Store(FAR, 3));
    all.has_used(ITSELF, &[(FAULTS, 1)]);
    all.ends();
    let begins = all.here();
    all.maps([FAR as u32, PAGE as u32], 3, 0, true);
    all.0.push(Step::Store(FAR, 1));
    all.forks(child, 2);
    all.waits(2, 2);
    all.adds(second, 3, ITS_NUMBER);
    all.comes_to(FIRST);
    all.0.push(Step::Store(FAR, 2));
    all.joins(3, ITS_NUMBER);
    alone("threads::a_fault_by_an_old_entry_is_counted", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for at in [FIRST, SECOND, THIRD] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let count = |host: &Host, what| host.counts()[what as usize];
        // Who is still held after this one has gone on, and how often each has happened by then.
        let mut goes_on_from = |at, what| {
            let before = count(&host, what);
            host.let_go(at);
            slow.serve(&mut host, |_, _| ());
            let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
            held.sort();
            (held, count(&host, what) - before)
        };
        assert_eq!(
            goes_on_from(SECOND, Count::Fault),
            (vec![FIRST, THIRD], 0),
            "the second one reads what the fork has left"
        );
        assert_eq!(
            goes_on_from(FIRST, Count::RightBack),
            (vec![THIRD], 1),
            "the first one gets its right back"
        );
        assert_eq!(
            goes_on_from(THIRD, Count::StaleRefusal),
            (vec![], 1),
            "the second one's CPU goes by its old entry"
        );
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// Two programs, and the second thread does the same in both. In the first one its CPU refuses a write by an old entry, as an Intel CPU does now
/// and then by itself (#5482). In the other one that CPU has flushed before. All places of the thread have the same names in both, and none
/// has the name of another one. So whoever wants to stumble at one of them finds it, whatever the CPU does.
#[cfg(carrick_planted)]
#[test]
fn an_old_entry_moves_no_name() {
    // Behind what `getrusage` writes, as above.
    const ITS_NUMBER: u32 = GIVES + 0x100;
    const BESIDE_IT: u32 = FAR as u32 + PAGE as u32;
    const ITS_OWN: u32 = BESIDE_IT + PAGE as u32;
    const NEW: u32 = ITS_OWN + PAGE as u32;
    // The child is made before it.
    const ITS_TURN: u32 = 3;
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let second = all.here();
    all.0.push(Step::Load(FAR));
    all.comes_to(SECOND);
    // A fault with places of its own comes right before the refusal, and is of the same kind.
    all.0.push(Step::Store(ITS_OWN.into(), 1));
    all.0.push(Step::Store(FAR, 3));
    // It comes to no place in this call. So whatever the refusal came to would stand alone under this one's name.
    all.is_told(GETTID, 3);
    all.maps([NEW, PAGE as u32], 3, 0, true);
    all.0.push(Step::Store(NEW.into(), 1));
    // The first one still sleeps then. If this ended the program, both would leave at once, and the last one comes to fewer places.
    all.leaves();
    let [refuses, has_flushed] = [false, true].map(|flushes| {
        let begins = all.here();
        all.maps([FAR as u32, 3 * PAGE as u32], 3, 0, true);
        all.0.push(Step::Store(FAR, 1));
        all.0.push(Step::Store(BESIDE_IT.into(), 1));
        all.forks(child, 2);
        all.waits(2, 2);
        all.adds(second, 3, ITS_NUMBER);
        all.comes_to(FIRST);
        if flushes {
            all.allows([FAR as u32, PAGE as u32], 1, true);
            all.allows([FAR as u32, PAGE as u32], 3, true)
        }
        all.0.push(Step::Store(FAR, 2));
        all.joins(3, ITS_NUMBER);
        all.ends();
        begins
    });
    alone("threads::an_old_entry_moves_no_name", || {
        let (mut host, mut slow, mut job) = (linux_then(2), Slow::new(PAGE), 0);
        // The kernel finds the loader's room for a test as it begins.
        slow.serve(&mut host, |_, _| ());
        let test = carrick_wire::stumbling().expect("the loader made room");
        let mut run = |what, begins: Begin| {
            let refused = |host: &Host| host.counts()[Count::StaleRefusal as usize];
            let before = refused(&host);
            test.begin(what, Spots::Nowhere { seed: 0 });
            job += 1;
            for at in [FIRST, SECOND] {
                host.hold(at)
            }
            launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            for at in [FIRST, SECOND] {
                host.let_go(at);
                slow.serve(&mut host, |_, _| ());
            }
            assert_eq!(slow.news.last(), Some(&(job, EXITED)), "how it ended");
            let places = test.list().expect("they are few");
            let its: Vec<_> = places.filter(|place| place.who == ITS_TURN).collect();
            let kinds = test.kinds().expect("they are few");
            let kinds: Vec<_> = kinds.filter(|its| its.kind.who == ITS_TURN).collect();
            let has_fault = kinds.iter().any(|its| its.kind.doing == Doing::Fault);
            assert!(has_fault, "a fault that brings a page has lost its name");
            let all_there = kinds.iter().all(|kind| its.contains(&kind.any));
            assert!(all_there, "a kind names a place that nobody has");
            // They are in no order.
            let kind = |turns: Turns| format!("{}: {}, {}", turns.kind, turns.all, turns.first);
            let kinds: BTreeSet<_> = kinds.into_iter().map(kind).collect();
            (refused(&host) - before, its, kinds)
        };
        for (what, words) in [
            (Stumble::NoMemory, "without memory"),
            (Stumble::WaitOnce, "with waits"),
        ] {
            let (refused, first, kinds) = run(what, refuses);
            assert_eq!(refused, 1, "its CPU goes by the old entry");
            let (refused, then, its_kinds) = run(what, has_flushed);
            assert_eq!(refused, 0, "its CPU has flushed");
            assert_eq!(first, then, "the names of its places {words}");
            assert_eq!(kinds, its_kinds, "the kinds of its places {words}");
            let names: BTreeSet<_> = first.iter().collect();
            assert_eq!(names.len(), first.len(), "two places have one name");
            println!("{} places {words}", first.len());
            assert!(!first.is_empty(), "it has no place at all")
        }
        stop(host)
    })
}
/// The first thread works for two seconds and sleeps, and the second one for one. Then that one looks at both clocks, by their numbers.
#[test]
fn whose_time_a_threads_clock_shows() {
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(SECOND);
    all.sees(clock_of(1), [2, 0]);
    all.sees(clock_of(2), [1, 0]);
    all.leaves();
    let begins = all.here();
    all.comes_to(FIRST);
    all.adds(second, 2, NUMBER);
    all.joins(2, NUMBER);
    all.ends();
    alone("threads::whose_time_a_threads_clock_shows", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        for at in [FIRST, SECOND] {
            host.hold(at)
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        for (at, seconds) in [(FIRST, 2), (SECOND, 1)] {
            only_one_is_at(&host, at);
            host.time_passes(Ticks(seconds * FakeCpu::HZ));
            host.let_go(at);
            slow.serve(&mut host, |_, _| ())
        }
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A thread's own time is read without the queue's lock. So whoever asks for it takes no more locks than whoever asks how late it is.
/// getrusage(2) takes one, for the most memory that the process had. To ask for the whole process takes one too, so the locks are counted.
#[test]
fn a_threads_own_time_needs_no_lock() {
    const TIMES: u64 = 10;
    let [of_the_process, of_the_thread] = CPU_TIMES;
    let shows = |clock| [CLOCK_GETTIME, clock, GIVES.into()];
    // Each of them, and how many locks it takes more than the first one.
    let asks = [
        ("how late it is", shows(1), 0),
        ("its clock", shows(of_the_thread), 0),
        ("its clock by its number", shows(clock_of(1)), 0),
        ("its usage", [GETRUSAGE, ITSELF, GIVES.into()], 1),
        ("its process's clock", shows(of_the_process), 1),
    ];
    let programs = asks.map(|(_, call, _)| {
        let mut all = Family::new();
        let begins = all.here();
        for _ in 0..TIMES {
            all.does(call)
        }
        all.ends();
        program(&all.0, begins.0)
    });
    alone("threads::a_threads_own_time_needs_no_lock", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        let mut jobs = 1..;
        let mut locks_of = |program| {
            let (before, job) = (host.locks(), jobs.next().unwrap());
            launch_linux(&mut host, job, [0; 3], program);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(job, EXITED)));
            host.locks() - before
        };
        let [first, ..] = &programs;
        // The first program of a machine finds nothing prepared.
        locks_of(first);
        let few = locks_of(first);
        for ((what, _, more), program) in asks.iter().zip(&programs) {
            assert_eq!(locks_of(program), few + more * TIMES, "the locks of {what}")
        }
        stop(host)
    })
}
/// sigaltstack(2): a new thread has none, and its maker keeps its own.
#[test]
fn a_new_thread_has_no_other_stack() {
    const DISABLED: u64 = 2;
    const LEN: u64 = 8192;
    let mut all = Family::new();
    let looks = |all: &mut Family, flags| {
        all.does([SIGALTSTACK, 0, TAKES.into()]);
        all.finds_at(u64::from(TAKES) + 8, flags)
    };
    let second = all.here();
    all.0.push(Step::Store(u64::from(TAKES) + 8, 7));
    looks(&mut all, DISABLED);
    all.leaves();
    let begins = all.here();
    all.puts(&[FAR, 0, LEN]);
    all.does([SIGALTSTACK, TAKES.into(), 0]);
    all.adds(second, 2, NUMBER);
    all.joins(2, NUMBER);
    all.0.push(Step::Store(u64::from(TAKES) + 8, 7));
    looks(&mut all, 0);
    all.ends();
    alone("threads::a_new_thread_has_no_other_stack", || {
        assert_eq!(
            // The new one waits for the only CPU until its maker sleeps.
            OneByOne::on(linux_then(1)).gaps_and_stops(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
impl OneByOne {
    fn gaps_and_stops(mut self, all: &Family, begins: Begin) -> Gaps {
        let gaps = self.gaps_of(all, begins);
        stop(self.host);
        gaps
    }
}

/// Two threads sleep at one number. A wake finds nobody at another one, and nobody if only one of the two sides says that the number is this
/// process's own. Asked for 0, it wakes one: futex(2) leaves that open, and Linux does so *(record: `futex`)*. In the end it says how many there
/// were, and not how many it might have woken.
#[test]
fn a_wake_finds_whom_it_means() {
    alone("threads::a_wake_finds_whom_it_means", || {
        let mut one = OneByOne::new();
        for ours in [0, PRIVATELY] {
            let other = ours ^ PRIVATELY;
            let mut all = Family::new();
            let sleeper = all.here();
            all.does(futex(WORD, WAIT | ours, 0));
            all.leaves();
            let begins = all.here();
            all.0.push(Step::Store(WORD.into(), 0));
            for id in [2, 3] {
                all.adds(sleeper, id, NUMBER + 8 * id)
            }
            all.comes_to(FIRST);
            for (number, how, most, woken) in [
                (BESIDE, ours, 1, 0),
                (WORD, other, 1, 0),
                (WORD, ours, 0, 1),
                (WORD, ours, 5, 1),
                (WORD, ours, 5, 0),
            ] {
                all.asks(futex(number, WAKE | how, most), so_many(woken))
            }
            all.ends();
            let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
            assert_eq!(end, EXITED, "whom a wake finds, with {ours}");
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        }
        stop(one.host)
    })
}
/// On one CPU a thread looks at a number and falls asleep, and only then its maker runs. That changes the number and finds a sleeper. If the
/// thread had looked before it takes the lock, somebody could come in between.
#[test]
fn nobody_comes_between_the_look_and_the_sleep() {
    let mut all = Family::new();
    let sleeper = all.here();
    all.does(futex(WORD, WAIT, 0));
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    all.adds(sleeper, 2, NUMBER);
    all.does([SCHED_YIELD, 0, 0]);
    all.0.push(Step::Store(WORD.into(), 1));
    all.asks(futex(WORD, WAKE, 1), so_many(1));
    all.joins(2, NUMBER);
    all.ends();
    let name = "threads::nobody_comes_between_the_look_and_the_sleep";
    alone(name, || {
        let mut one = OneByOne::on(linux_then(1));
        let (end, _) = one.goes_through(&all, begins, &[]);
        assert_eq!(end, EXITED, "a wake has missed the sleeper");
        stop(one.host)
    })
}
/// If the number isn't the one that the caller expects, it hears EAGAIN and doesn't sleep. In a child nobody has touched the page yet, so the
/// CPU can't read it, and the kernel gets it first. EFAULT is only for a place where nothing is.
#[test]
fn a_sleeper_looks_at_the_number() {
    const NOWHERE: u32 = 8;
    let far = FAR as u32;
    let mut all = Family::new();
    let child = all.here();
    all.asks(futex(far, WAIT, 7), Errno::EAGAIN.into());
    all.asks(futex(NOWHERE, WAIT, 7), Errno::EFAULT.into());
    let ours = futex(NOWHERE, WAIT | PRIVATELY, 7);
    all.asks(ours, Errno::EFAULT.into());
    all.asks(futex(far + 2, WAIT, 7), Errno::EINVAL.into());
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 8));
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::a_sleeper_looks_at_the_number", || {
        assert_eq!(
            gaps_of(&all, begins),
            Gaps::NONE,
            "nothing here is unwritten"
        )
    })
}
/// The number changes and nobody wakes the sleeper, but a signal does. The call says EINTR, as the handler has no `SA_RESTART`: signal(7). It
/// has nothing to say about the number.
#[test]
fn a_signal_ends_a_sleep() {
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let second = all.here();
    all.comes_to(FIRST);
    all.0.push(Step::Store(WORD.into(), 1));
    all.does([KILL, 1, usr1.get().into()]);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.adds(second, 2, NUMBER);
    all.asks(futex(WORD, WAIT, 0), Errno::EINTR.into());
    all.finds_at(HANDLED, 1);
    all.ends();
    alone("threads::a_signal_ends_a_sleep", || {
        let mut one = OneByOne::new();
        let (end, _) = one.goes_through(&all, begins, &[FIRST]);
        assert_eq!(end, EXITED, "what a sleeper hears of a signal");
        stop(one.host)
    })
}
/// `set_tid_address(2)` says "if the thread is sharing memory with other threads". So a process with one thread leaves the word alone,
/// though others have the page. A child of `vfork` has its parent's memory, and clears it.
#[test]
fn only_a_shared_memory_hears_a_farewell() {
    const SHARED_PAGE: u32 = 0x3000_0000;
    let place = u64::from(SHARED_PAGE);
    let mut all = Family::new();
    let says_where = |all: &mut Family, id| {
        all.0.push(Step::Call([SET_TID_ADDRESS, place, 0]));
        all.back(WRONG, id);
        all.0.push(Step::Call([EXIT, 0, 0]))
    };
    let own = all.here();
    says_where(&mut all, 2);
    let lent = all.here();
    says_where(&mut all, 3);
    let begins = all.here();
    let there = UserVa::new(place).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(SHARED_PAGE, 3), len], there.into());
    all.0.push(Step::Store(place, 5));
    all.forks(own, 2);
    all.waits_for_a_good_one(2);
    all.finds_at(place, 5);
    all.lends(VFORK, lent, 3);
    all.finds_at(place, 0);
    all.waits_for_a_good_one(3);
    all.ends();
    alone("threads::only_a_shared_memory_hears_a_farewell", || {
        let mut one = OneByOne::new();
        let (end, _) = one.goes_through(&all, begins, &[]);
        assert_eq!(end, EXITED, "whose word a farewell clears");
        stop(one.host)
    })
}
/// A thread says that its number is in shared memory, and one sleeps there. Then nobody may write there any more, and the thread leaves. Its
/// number stays, and the sleeper goes on *(record: `set_tid_address-unwritable`)*.
#[test]
fn a_farewell_wakes_where_nobody_may_write() {
    const SHARED_PAGE: u32 = 0x3000_0000;
    let place = u64::from(SHARED_PAGE);
    let mut all = Family::new();
    let second = all.here();
    all.0.push(Step::Call([SET_TID_ADDRESS, place, 0]));
    all.back(WRONG, 2);
    all.comes_to(FIRST);
    all.does([MPROTECT, with_a_third(SHARED_PAGE, 1), PAGE as u64]);
    all.leaves();
    let begins = all.here();
    let there = UserVa::new(place).expect("a user address");
    let len = with_a_fourth(PAGE as u32, SHARED | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(SHARED_PAGE, 3), len], there.into());
    all.0.push(Step::Store(place, 5));
    all.adds(second, 2, NUMBER);
    all.does(futex(SHARED_PAGE, WAIT, 5));
    all.finds_at(place, 5);
    all.ends();
    alone("threads::a_farewell_wakes_where_nobody_may_write", || {
        let mut one = OneByOne::new();
        let (end, _) = one.goes_through(&all, begins, &[FIRST]);
        assert_eq!(end, EXITED, "a sleeper where nobody may write");
        stop(one.host)
    })
}
/// A thread leaves, and there is no memory for the page where it says so. Its sibling would sleep for ever, so the process is killed, as if
/// a program had written there.
#[test]
fn a_farewell_without_memory_ends_the_process() {
    // The child only ever reads there, so it has the page with its parent. A farewell is the first to write.
    let (word, is_there) = (FAR as u32, 0x0707_0707);
    let flags = (A_THREAD | CLEARS).into();
    let mut all = Family::new();
    let second = all.here();
    all.comes_to(SECOND);
    all.leaves();
    let child = all.here();
    all.comes_to(FIRST);
    all.0
        .push(Step::Call([CLONE, flags, with_a_fourth(0, word)]));
    all.back(second, 3);
    all.joins(is_there, word);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_one_that(2, SIGKILL);
    all.ends();
    let name = "threads::a_farewell_without_memory_ends_the_process";
    alone(name, || {
        without_memory_from(SECOND, &program(&all.0, begins.0))
    })
}
/// There is no memory for a thread, at each place where `clone` needs some. It says ENOMEM each time, and the program goes on. Nothing is left
/// of the thread that never was, its number included.
#[test]
fn a_clone_without_memory_is_refused() {
    let mut all = Family::new();
    let second = all.here();
    all.leaves();
    let begins = all.here();
    all.adds(second, 2, NUMBER);
    // Whoever tries all the places has waited for each thread that came of it.
    all.finds_at(NUMBER.into(), 0);
    all.ends();
    alone("threads::a_clone_without_memory_is_refused", || {
        let (mut host, mut slow) = (short::<false>(), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        stop(host)
    })
}
/// Each is counted, and nobody dies of it: the operations of futex(2) for locks that know their owner, its two newer calls, and a thread
/// with folders of its own.
/// No mistake: checks that each unwritten thread call and flag answers ENOSYS and is counted.
#[test]
fn what_isnt_written_is_counted() {
    const FOLDERS: u32 = 0x200;
    /// Operations for locks that know their owner: LOCK_PI..=TRYLOCK_PI, WAIT_REQUEUE_PI..=LOCK_PI2.
    const OF_AN_OWNER: [u32; 6] = [6, 7, 8, 11, 12, 13];
    const FUTEX_WAITV: u64 = 449;
    const FUTEX_WAIT: u64 = 455;
    let own_folders = [CLONE, u64::from(A_THREAD & !FOLDERS), with_a_fourth(0, 0)];
    let mut all = Family::new();
    let begins = all.here();
    let mut unwritten = 0;
    let newer = [FUTEX_WAITV, FUTEX_WAIT].map(|call| [call, WORD.into(), 1]);
    for call in [own_folders]
        .into_iter()
        .chain(newer)
        .chain(OF_AN_OWNER.into_iter().map(|other| futex(WORD, other, 0)))
    {
        all.asks(call, Errno::ENOSYS.into());
        unwritten += 1
    }
    all.ends();
    let file = program(&all.0, begins.0);
    alone("threads::what_isnt_written_is_counted", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &file);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, unwritten, "what is counted");
        stop(host)
    })
}
/// Two threads sleep in `rt_sigsuspend` at the same time with different masks. Each wakes on its own unblocked signal
/// and restores its own mask behind the handler.
#[test]
fn two_threads_sleep_with_their_own_masks() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let usr2 = Signal::SIGUSR2;
    let a_sleep = [cuts::RT_SIGSUSPEND, TAKES.into(), SET.into()];
    let mut all = Family::new();
    let handler1 = all.handler_marks(HANDLED, 1);
    let handler2 = all.handler_marks(HANDLED + 8, 2);

    // Thread 2: runs on its own stack so its signal frame doesn't overlap thread 1's.
    // Inherits SIGUSR2, adds SIGUSR1, sleeps in rt_sigsuspend allowing SIGUSR1 (blocking SIGUSR2), checks mask restored.
    let second_takes = TAKES + 16;
    let second_gives = GIVES + 16;
    let second = all.here();
    all.0.push(Step::Store(second_takes.into(), bit(usr1)));
    all.does(hold_back(second_takes, 0));
    all.0.push(Step::Store(second_takes.into(), bit(usr2)));
    all.asks(
        [cuts::RT_SIGSUSPEND, second_takes.into(), SET.into()],
        Errno::EINTR.into(),
    );
    all.does(hold_back(0, second_gives));
    all.finds_at(second_gives.into(), bit(usr1) | bit(usr2));
    all.leaves();

    // Thread 3 (sender): blocks both signals so it never takes them, waits at FIRST until both sleepers sleep,
    // sends SIGUSR1 then SIGUSR2, then exits.
    let sender_takes = TAKES + 32;
    let sender = all.here();
    all.0
        .push(Step::Store(sender_takes.into(), bit(usr1) | bit(usr2)));
    all.does(hold_back(sender_takes, 0));
    all.comes_to(FIRST);
    all.does([KILL, 1, usr1.get().into()]);
    all.does([KILL, 1, usr2.get().into()]);
    all.leaves();

    // Thread 1: blocks SIGUSR2, installs handlers, spawns thread 2 (with its own stack at FAR + 0x800) and sender,
    // sleeps in rt_sigsuspend allowing SIGUSR2 (blocking SIGUSR1).
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.0.push(Step::Store(HANDLED + 8, 0));
    all.catches(usr1, handler1, 0, 0);
    all.catches(usr2, handler2, 0, 0);
    all.puts(&[bit(usr2)]);
    all.does(hold_back(TAKES, 0));
    let flags = A_THREAD | TELLS_PARENT | CLEARS;
    let second_stack = (FAR as u32) + 0x800;
    all.0.push(Step::Call([
        CLONE,
        with_a_third(flags, NUMBER),
        with_a_fourth(second_stack, NUMBER),
    ]));
    all.back(second, 2);
    all.adds(sender, 3, NUMBER + 8);
    all.puts(&[bit(usr1)]);
    all.asks(a_sleep, Errno::EINTR.into());
    all.comes_to(SECOND);
    all.finds_at(HANDLED, 1);
    all.finds_at(HANDLED + 8, 2);
    all.does(hold_back(0, GIVES));
    all.finds_at(GIVES.into(), bit(usr2));
    all.ends();

    alone("threads::two_threads_sleep_with_their_own_masks", || {
        let mut one = OneByOne::on(linux_with(3));
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
        assert_eq!(end, EXITED, "both threads woke on their own signals");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// A second thread sleeps in `rt_sigsuspend`, and the first one calls `execve`. The new program keeps the mask from before that sleep,
/// and its own `rt_sigsuspend` works.
#[test]
fn an_exec_clears_a_siblings_temporary_mask() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let hup = Signal::SIGHUP;
    let int = Signal::SIGINT;
    let a_sleep = [cuts::RT_SIGSUSPEND, TAKES.into(), SET.into()];
    let mut old = Family::new();
    let second = old.here();
    old.puts(&[bit(int)]);
    old.does(a_sleep);
    let begins = old.here();
    old.puts(&[bit(hup)]);
    old.does(hold_back(TAKES, 0));
    old.adds(second, 2, NUMBER);
    old.does([SCHED_YIELD, 0, 0]);
    old.does([EXECVE, FAR, 0]);

    let mut next = Family::new();
    let handler = next.here();
    next.does([RT_SIGRETURN, 0, 0]);
    let starts = next.here();
    next.does(hold_back(0, GIVES));
    next.finds_at(GIVES.into(), bit(hup));
    next.catches(hup, handler, 0, 0);
    next.does([KILL, 1, u64::from(hup.get())]);
    next.puts(&[0]);
    next.asks(a_sleep, Errno::EINTR.into());
    next.does(hold_back(0, GIVES));
    next.finds_at(GIVES.into(), bit(hup));
    next.ends();

    let first = file(b"/other\0", &old.0, begins.0);
    let other = file(b"", &next.0, starts.0);
    let other = File {
        path: c"/other",
        ..File::unnamed(&other)
    };
    let image = linux_files(Features::default(), &[File::unnamed(&first), other]);
    alone("threads::an_exec_clears_a_siblings_temporary_mask", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &image);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the new program ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 0, "nothing here is unwritten");
        stop(host)
    })
}
/// `FUTEX_WAIT_BITSET` sleeps like `FUTEX_WAIT` when all bits are set, with `FUTEX_CLOCK_REALTIME` or without, and private or not.
/// A zero mask is EINVAL, and an expired time is ETIMEDOUT.
/// No mistake: exercises `FUTEX_WAIT_BITSET` with and without `FUTEX_CLOCK_REALTIME` and `FUTEX_PRIVATE_FLAG`.
#[test]
fn a_wait_with_all_bits_sleeps_and_wakes() {
    const WAIT_BITSET: u32 = 9;
    const CLOCK_REALTIME: u32 = 256;
    let wait_all = |number: u32, op: u32, expected: u32, time: u32| {
        [
            carrick_ladder::hosted::with_all_sixth(FUTEX),
            with_a_third(number, expected),
            with_a_fourth(op, time),
        ]
    };
    let mut all = Family::new();
    let cases = [
        (WAIT_BITSET, WAKE),
        (WAIT_BITSET | PRIVATELY, WAKE | PRIVATELY),
        (WAIT_BITSET | CLOCK_REALTIME, WAKE),
        (WAIT_BITSET | PRIVATELY | CLOCK_REALTIME, WAKE | PRIVATELY),
    ];
    let mut workers = Vec::new();
    for (wait_op, _) in cases {
        let start = all.here();
        all.does(wait_all(WORD, wait_op, 0, 0));
        all.leaves();
        workers.push(start);
    }
    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    for (id, ((wait_op, wake_op), start)) in (2u32..).zip(cases.into_iter().zip(workers)) {
        all.adds(start, id, NUMBER);
        all.does([SCHED_YIELD, 0, 0]);
        all.asks(futex(WORD, wake_op, 1), so_many(1));
        all.does(wait_all(NUMBER, WAIT_BITSET | CLOCK_REALTIME, id, 0));
        all.finds_at(NUMBER.into(), 0);
        // Zero bits is EINVAL, and a time of 0 is already over.
        all.asks(wait_all(WORD, wait_op, 0, TAKES), Errno::ETIMEDOUT.into());
        all.asks(futex(WORD, wait_op, 0), Errno::EINVAL.into());
    }
    all.ends();
    alone("threads::a_wait_with_all_bits_sleeps_and_wakes", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(last, Some(&(1, EXITED)), "how the first thread ended");
        let counted = host.counts()[Count::UnknownCall as usize];
        assert_eq!(counted, 0, "nothing here is unwritten");
        stop(host)
    })
}
/// Like glibc's thread exit: a thread blocks every signal and leaves. Its sibling's mask is its own, and the process still dies
/// of SIGTERM and of SIGPIPE.
#[test]
fn a_glibc_thread_exit_does_not_block_siblings() {
    const SIGPIPE: u64 = 13;
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = bit(Signal::SIGUSR1);
    let usr2 = bit(Signal::SIGUSR2);

    let mut all = Family::new();
    // Helper thread: blocks all signals and exits (like glibc's pthread exit).
    let mask_all_and_leave = all.here();
    all.puts(&[u64::MAX]);
    all.does(hold_back(TAKES, 0));
    all.leaves();

    // Child 1: spawns mask_all_and_leave, joins it, checks own mask is still 0, then kills self with SIGTERM.
    let child_term = all.here();
    all.adds(mask_all_and_leave, 3, NUMBER);
    all.joins(3, NUMBER);
    all.does(hold_back(0, GIVES));
    all.finds_at(GIVES.into(), 0);
    all.does([KILL, 2, SIGTERM]);
    all.ends();

    // Child 2: spawns mask_all_and_leave, joins it, writes to a broken pipe -> dies of SIGPIPE.
    let child_pipe = all.here();
    all.adds(mask_all_and_leave, 5, NUMBER);
    all.joins(5, NUMBER);
    all.asks([PIPE2, GIVES.into(), 0], ().into());
    all.does([CLOSE, 3, 0]);
    all.0.push(Step::Store(TAKES.into(), 0x41));
    all.does([WRITE, with_a_third(4, 1), TAKES.into()]);
    all.ends();

    // Sibling for Child 3: inherits SIGUSR1, adds SIGUSR2, checks it sees both, exits.
    let sibling_mask = all.here();
    all.does(hold_back(0, GIVES));
    all.finds_at(GIVES.into(), usr1);
    all.puts(&[usr2]);
    all.does(hold_back(TAKES, 0));
    all.does(hold_back(0, GIVES));
    all.finds_at(GIVES.into(), usr1 | usr2);
    all.leaves();

    // Child 3: blocks SIGUSR1, spawns sibling_mask, joins it, checks own mask is still only SIGUSR1.
    let child_mask = all.here();
    all.puts(&[usr1]);
    all.does(hold_back(TAKES, 0));
    all.adds(sibling_mask, 7, NUMBER);
    all.joins(7, NUMBER);
    all.does(hold_back(0, GIVES));
    all.finds_at(GIVES.into(), usr1);
    all.ends();

    let begins = all.here();
    all.forks(child_term, 2);
    all.waits_for_one_that(2, SIGTERM);
    all.forks(child_pipe, 4);
    all.waits_for_one_that(4, SIGPIPE);
    all.forks(child_mask, 6);
    all.waits_for_a_good_one(6);
    all.ends();

    alone(
        "threads::a_glibc_thread_exit_does_not_block_siblings",
        || {
            // One CPU: the new thread waits for the CPU until its maker sleeps in `joins`.
            let mut one = OneByOne::on(linux_with(1));
            // Nor does its slice end before that.
            one.host.stop_the_clock();
            let (end, gaps) = one.goes_through(&all, begins, &[]);
            assert_eq!(end, EXITED, "all three children ended as expected");
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
            stop(one.host)
        },
    )
}
impl Family {
    /// Another thread with its own stack so its signal frames never overlap its maker's.
    pub(super) fn adds_on_stack(&mut self, does: Begin, id: u32, number: u32, stack: u32) {
        let flags = A_THREAD | TELLS_PARENT | CLEARS;
        self.0.push(Step::Call([
            CLONE,
            with_a_third(flags, number),
            with_a_fourth(stack, number),
        ]));
        self.back(does, id)
    }
}
/// A signal arrives beside a new thread: the new thread inherits its maker's mask and receives signals cleanly once it runs.
#[test]
fn a_signal_beside_a_new_thread() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);

    // New thread: inherits SIGUSR1 blocked, waits at FIRST until its maker is in `joins`, then unblocks it and runs the handler.
    let second_takes = TAKES + 16;
    let second = all.here();
    all.comes_to(FIRST);
    all.finds_at(HANDLED, 0);
    all.0.push(Step::Store(second_takes.into(), bit(usr1)));
    all.does(let_through(second_takes));
    all.leaves();

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.puts(&[bit(usr1)]);
    all.does(hold_back(TAKES, 0));
    all.does([KILL, 1, usr1.get().into()]);
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.joins(2, NUMBER);
    all.finds_at(HANDLED, 1);
    all.ends();

    alone("threads::a_signal_beside_a_new_thread", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
        assert_eq!(end, EXITED, "new thread inherited mask and took the signal");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// A signal comes for the process while thread 2 is leaving (its `CLONE_CHILD_CLEARTID` is held at `NUMBER`). That one runs no handler any
/// more, so thread 3 is told at once, and wakes from `pause` to run it.
#[test]
fn a_signal_beside_a_thread_that_goes() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);

    // Thread 2 (TID 2): unblocks SIGUSR1 (inherited blocked), then immediately calls raw exit(0).
    // Its CLONE_CHILD_CLEARTID write to NUMBER is held by the test so SIGUSR1 arrives while it is leaving!
    let leaving_takes = TAKES + 16;
    let leaving = all.here();
    all.0.push(Step::Store(leaving_takes.into(), bit(usr1)));
    all.does(let_through(leaving_takes));
    all.leaves();

    // Thread 3 (TID 3): unblocks SIGUSR1, sleeps in pause. The signal wakes it.
    let waiter_takes = TAKES + 32;
    let waiter = all.here();
    all.0.push(Step::Store(waiter_takes.into(), bit(usr1)));
    all.does(let_through(waiter_takes));
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.leaves();

    // Thread 1 (TID 1): blocks SIGUSR1, spawns Thread 2 (held at NUMBER on exit) and Thread 3 (sleeping in pause),
    // waits at FIRST until Thread 2 is held at NUMBER and Thread 3 is in pause, sends SIGUSR1 (TID 2 comes before TID 3, and is leaving),
    // then waits at SECOND until Thread 3 finishes and exits.
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.puts(&[bit(usr1)]);
    all.does(hold_back(TAKES, 0));
    all.adds(leaving, 2, NUMBER);
    all.adds_on_stack(waiter, 3, NUMBER + 8, (FAR as u32) + 0x800);
    all.comes_to(FIRST);
    all.does([KILL, 1, usr1.get().into()]);
    all.comes_to(SECOND);
    all.finds_at(HANDLED, 1);
    all.ends();

    alone("threads::a_signal_beside_a_thread_that_goes", || {
        let (mut host, mut slow) = (linux_with(3), Slow::new(PAGE));
        let word = u64::from(NUMBER);
        for at in [word, FIRST, SECOND] {
            host.hold(at);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        // First hold on `word` is Thread 1 writing CLONE_PARENT_SETTID for Thread 2.
        slow.serve(&mut host, |_, _| ());
        // Only that one goes on. Thread 2 comes to `word` too, with its CLONE_CHILD_CLEARTID clear inside `says_farewell`, and is held
        // there. If the hold went away for a moment, Thread 2 could be gone before the signal.
        host.let_one_pass(word);
        slow.serve(&mut host, |_, _| ());
        // Now Thread 2 is held at `word` (leaving), Thread 3 is sleeping in `pause`, and Thread 1 is held at `FIRST`.
        // Let Thread 1 send SIGUSR1 (which alerts Thread 3, as Thread 2 is leaving) and stop at SECOND.
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        // Release Thread 1 to verify HANDLED == 1 and exit. Thread 2 is still held, so it can't have passed the signal on.
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        // Release Thread 2, which goes.
        host.let_go(word);
        slow.serve(&mut host, |_, _| ());
        let last = slow.news.last();
        assert_eq!(
            last,
            Some(&(1, EXITED)),
            "another thread than the leaving one took the signal"
        );
        stop(host)
    })
}
/// A thread leaves, and is held where it clears its number. Its maker holds SIGUSR2 back, and sends it to the process, and to that thread too. The
/// thread doesn't hold it back, but takes none any more, so nobody dies. The one for the process waits *(record: `thread_own`, whose first
/// thread goes on as soon as the number is cleared)*.
#[test]
fn a_thread_that_leaves_takes_no_signal() {
    let usr2 = Signal::SIGUSR2;
    let bit = 1u64 << (usr2.get() - 1);
    let mut all = Family::new();
    let leaving = all.here();
    all.leaves();

    let begins = all.here();
    all.adds(leaving, 2, NUMBER);
    all.comes_to(FIRST);
    all.puts(&[bit]);
    all.does(hold_back(TAKES, 0));
    all.does([KILL, 1, usr2.get().into()]);
    all.does([TGKILL, with_a_third(1, usr2.get().into()), 2]);
    all.comes_to(SECOND);
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), bit);
    all.ends();

    alone("threads::a_thread_that_leaves_takes_no_signal", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        let word = u64::from(NUMBER);
        for at in [word, FIRST, SECOND] {
            host.hold(at);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        // The first one there is the maker, which writes the number. The second one is the thread, which clears it.
        slow.serve(&mut host, |_, _| ());
        host.let_one_pass(word);
        slow.serve(&mut host, |_, _| ());
        // Now the thread is there, and the maker at `FIRST`. That one sends both, and then the thread goes.
        for at in [FIRST, word, SECOND] {
            host.let_go(at);
            slow.serve(&mut host, |_, _| ());
        }
        let last = slow.news.last();
        assert_eq!(
            last,
            Some(&(1, EXITED)),
            "nobody takes a signal that would kill"
        );
        stop(host)
    })
}
/// Whoever was told of a process-directed signal holds it back before taking it — via all three paths:
/// 1. `rt_sigprocmask(SIG_BLOCK)`
/// 2. another signal's handler `sa_mask`
/// 3. returning from `ppoll` with a temporary mask (which restores the old mask via `wakes`).
///
/// In every case, `passes_on` alerts an eligible sibling so the signal is never lost.
#[test]
fn whoever_was_told_holds_it_back() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let usr2 = Signal::SIGUSR2;

    alone("threads::whoever_was_told_holds_it_back", || {
        let mut one = OneByOne::on(linux_with(3));

        // Path 1: rt_sigprocmask(SIG_BLOCK)
        // Thread 1 (TID 1) is held reading its new mask at TAKES inside rt_sigprocmask; Thread 3 sends SIGUSR1
        // (alerting TID 1 < TID 2); when TAKES is released, Thread 1 blocks SIGUSR1 and passes it on to Thread 2.
        {
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);

            let second = all.here();
            all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
            all.leaves();

            let sender_takes = TAKES + 16;
            let sender = all.here();
            all.0.push(Step::Store(sender_takes.into(), bit(usr1)));
            all.does(hold_back(sender_takes, 0));
            all.comes_to(FIRST);
            all.does([KILL, 1, usr1.get().into()]);
            all.leaves();

            let begins = all.here();
            all.0.push(Step::Store(FAR, 0));
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(usr1, handler, 0, 0);
            all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
            all.adds(sender, 3, NUMBER + 8);
            all.puts(&[bit(usr1)]);
            all.comes_to(SECOND);
            // Inside rt_sigprocmask, kernel reads TAKES (held!) before taking SignalsL.
            all.does(hold_back(TAKES, 0));
            all.comes_to(THIRD);
            all.finds_at(HANDLED, 1);
            all.ends();

            let mask_at = u64::from(TAKES);
            for at in [FIRST, SECOND, THIRD] {
                one.host.hold(at);
            }
            one.ran += 1;
            let job = one.ran;
            launch_linux(&mut one.host, job, [0; 3], &program(&all.0, begins.0));
            one.slow.serve(&mut one.host, |_, _| ());
            one.host.hold(mask_at);
            one.host.let_go(SECOND);
            one.slow.serve(&mut one.host, |_, _| ());
            one.host.let_go(FIRST);
            one.slow.serve(&mut one.host, |_, _| ());
            one.host.let_go(mask_at);
            one.slow.serve(&mut one.host, |_, _| ());
            one.host.let_go(THIRD);
            one.slow.serve(&mut one.host, |_, _| ());
            let last = one.slow.news.last();
            assert_eq!(
                last,
                Some(&(job, EXITED)),
                "all paths passed the signal on (sigprocmask)"
            );
        }

        // Path 2: handler sa_mask blocks SIGUSR2 when Thread 1 enters SIGUSR1's handler
        {
            let mut all = Family::new();
            let handler1 = all.here();
            all.0.push(Step::Store(HANDLED, 1));
            all.comes_to(THIRD);
            // Before this handler ends. After that the first thread lets SIGUSR2 through again, and could take it itself.
            all.finds_at(HANDLED + 8, 2);
            all.does([RT_SIGRETURN, 0, 0]);
            let handler2 = all.handler_marks(HANDLED + 8, 2);

            let second_takes = TAKES + 16;
            let second = all.here();
            all.0.push(Step::Store(second_takes.into(), bit(usr1)));
            all.does(hold_back(second_takes, 0));
            all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
            all.leaves();

            let sender_takes = TAKES + 32;
            let sender = all.here();
            all.0
                .push(Step::Store(sender_takes.into(), bit(usr1) | bit(usr2)));
            all.does(hold_back(sender_takes, 0));
            all.comes_to(FIRST);
            all.does([KILL, 1, usr1.get().into()]);
            all.does([KILL, 1, usr2.get().into()]);
            all.leaves();

            let begins = all.here();
            all.0.push(Step::Store(FAR, 0));
            all.0.push(Step::Store(HANDLED, 0));
            all.0.push(Step::Store(HANDLED + 8, 0));
            all.catches(usr1, handler1, 0, bit(usr2));
            all.catches(usr2, handler2, 0, 0);
            all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
            all.adds(sender, 3, NUMBER + 8);
            all.comes_to(SECOND);
            all.is_told(GETTID, 1);
            all.finds_at(HANDLED, 1);
            all.finds_at(HANDLED + 8, 2);
            all.ends();

            let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND, THIRD]);
            assert_eq!(end, EXITED, "all paths passed the signal on (sa_mask)");
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        }

        // Path 3: ppoll with a temporary mask unblocks SIGUSR1 while polling; a byte arrives so ppoll returns
        // without taking SIGUSR1, `wakes` restores the mask blocking SIGUSR1, and passes SIGUSR1 on to Thread 2.
        {
            const POLLIN: u64 = 1;
            let mut all = Family::new();
            let handler = all.handler_marks(HANDLED, 1);

            let second_takes = TAKES + 16;
            let second = all.here();
            all.0.push(Step::Store(second_takes.into(), bit(usr1)));
            all.does(let_through(second_takes));
            all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
            all.leaves();

            let sender_buf = TAKES + 32;
            let sender = all.here();
            all.comes_to(FIRST);
            all.0.push(Step::Store(sender_buf.into(), 0x42));
            all.asks(
                [WRITE, with_a_third(4, 1), sender_buf.into()],
                ByteCount::capped(1).into(),
            );
            all.does([KILL, 1, usr1.get().into()]);
            all.leaves();

            let begins = all.here();
            all.0.push(Step::Store(FAR, 0));
            all.0.push(Step::Store(HANDLED, 0));
            all.catches(usr1, handler, 0, 0);
            all.asks([PIPE2, GIVES.into(), 0], ().into());
            all.puts(&[bit(usr1)]);
            all.does(hold_back(TAKES, 0));
            all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
            all.adds(sender, 3, NUMBER + 8);
            let pfd = TAKES + 64;
            let empty_mask = TAKES + 48;
            all.0.push(Step::Store(pfd.into(), 3 | (POLLIN << 32)));
            all.0.push(Step::Store(empty_mask.into(), 0));
            all.asks(
                [
                    with_a_fifth(PPOLL, SET),
                    with_a_third(pfd, 0),
                    with_a_fourth(1, empty_mask),
                ],
                ByteCount::capped(1).into(),
            );
            all.comes_to(SECOND);
            all.finds_at(HANDLED, 1);
            all.ends();

            let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
            assert_eq!(end, EXITED, "all paths passed the signal on (ppoll end)");
            assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        }
        stop(one.host)
    })
}
/// The same, and it holds the signal back only while it sleeps in `rt_sigsuspend`. The signal comes as the kernel reads that mask. The second
/// thread takes it, and only then wakes the first one. If nobody told the second one, both would sleep for ever.
#[test]
fn whoever_was_told_falls_asleep_without_it() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let (usr1, usr2) = (Signal::SIGUSR1, Signal::SIGUSR2);
    let mask = TAKES + 48;
    let mut all = Family::new();
    let handler1 = all.handler_marks(HANDLED, 1);
    let handler2 = all.handler_marks(HANDLED + 8, 2);

    let second = all.here();
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.does([TGKILL, with_a_third(1, usr2.get().into()), 1]);
    all.leaves();

    let sender = sends_when_let(&mut all, usr1);

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.0.push(Step::Store(HANDLED + 8, 0));
    all.catches(usr1, handler1, 0, 0);
    all.catches(usr2, handler2, 0, 0);
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.adds(sender, 3, NUMBER + 8);
    all.0.push(Step::Store(mask.into(), bit(usr1)));
    all.asks(
        [cuts::RT_SIGSUSPEND, mask.into(), SET.into()],
        Errno::EINTR.into(),
    );
    all.finds_at(HANDLED, 1);
    all.finds_at(HANDLED + 8, 2);
    all.ends();

    alone("threads::whoever_was_told_falls_asleep_without_it", || {
        let (mut host, mut slow) = (linux_with(3), Slow::new(PAGE));
        for at in [FIRST, mask.into()] {
            host.hold(at);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        // The program writes the mask, and then the kernel reads it.
        slow.serve(&mut host, |_, _| ());
        host.let_one_pass(mask.into());
        slow.serve(&mut host, |_, _| ());
        for at in [FIRST, mask.into()] {
            host.let_go(at);
            slow.serve(&mut host, |_, _| ());
        }
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "the other thread took it, and woke the first one"
        );
        stop(host)
    })
}
/// The same, and the mask that holds the signal back is the one from before a handler. The handler has let the signal through, and it comes as
/// `rt_sigreturn` reads the frame. The first thread never lets it through again, so only the second one can take it.
#[test]
fn whoever_was_told_ends_its_handler() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let (usr1, usr2) = (Signal::SIGUSR1, Signal::SIGUSR2);
    let mut all = Family::new();
    let handler1 = all.handler_marks(HANDLED, 1);
    let handler2 = all.here();
    all.puts(&[bit(usr1)]);
    all.does(let_through(TAKES));
    all.does([RT_SIGRETURN, 0, 0]);

    let second_takes = TAKES + 48;
    let second = all.here();
    all.0.push(Step::Store(second_takes.into(), bit(usr1)));
    all.does(let_through(second_takes));
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.leaves();

    let sender = sends_when_let(&mut all, usr1);

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    handlers::install_altstack(&mut all, PRIVATE, handlers::ALT_LEN.into());
    all.catches(usr1, handler1, 0, 0);
    all.catches(usr2, handler2, SA_ONSTACK, 0);
    all.puts(&[bit(usr1)]);
    all.does(hold_back(TAKES, 0));
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.adds(sender, 3, NUMBER + 8);
    all.does([TGKILL, with_a_third(1, usr2.get().into()), 1]);
    all.comes_to(SECOND);
    all.finds_at(HANDLED, 1);
    all.ends();

    alone("threads::whoever_was_told_ends_its_handler", || {
        let mut one = OneByOne::on(linux_with(3));
        let places = [FIRST, handlers::FPSTATE_AT, SECOND];
        let (end, gaps) = one.goes_through(&all, begins, &places);
        assert_eq!(
            end, EXITED,
            "the other thread took it while the first one held it back"
        );
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// A thread that holds this signal back, waits at `FIRST`, and sends it to the process.
fn sends_when_let(all: &mut Family, signal: Signal) -> Begin {
    let takes = TAKES + 32;
    let begins = all.here();
    all.0
        .push(Step::Store(takes.into(), 1u64 << (signal.get() - 1)));
    all.does(hold_back(takes, 0));
    all.comes_to(FIRST);
    all.does([KILL, 1, signal.get().into()]);
    all.leaves();
    begins
}
/// A thread-directed signal (`tgkill`) goes only to its target thread's `for_thread`, never to a sibling.
#[test]
fn a_signal_goes_to_its_thread() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let usr2 = Signal::SIGUSR2;
    let mut all = Family::new();
    let handler1 = all.handler_marks(HANDLED, 1);
    let handler2 = all.handler_marks(HANDLED + 8, 2);

    // Thread 2: unblocks SIGUSR1 (inherited blocked), and sleeps in pause until SIGUSR2 comes for it. It stays until thread 1 has sent
    // both, so whichever signal wakes it, thread 1 gets as far as its comparison.
    let second_takes = TAKES + 16;
    let second = all.here();
    all.0.push(Step::Store(second_takes.into(), bit(usr1)));
    all.does(let_through(second_takes));
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.comes_to(SECOND);
    all.leaves();

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.0.push(Step::Store(HANDLED + 8, 0));
    all.catches(usr1, handler1, 0, 0);
    all.catches(usr2, handler2, 0, 0);
    // Block SIGUSR1 on Thread 1; spawn Thread 2 (which unblocks SIGUSR1).
    all.puts(&[bit(usr1)]);
    all.does(hold_back(TAKES, 0));
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.comes_to(FIRST);
    // Direct SIGUSR1 to Thread 1 (TID 1): Thread 2 unblocks SIGUSR1, so if it went to for_process Thread 2 would steal it!
    all.does([TGKILL, with_a_third(1, usr1.get().into()), 1]);
    // Direct SIGUSR2 to Thread 2 (TID 2): Thread 2 wakes from pause and handles SIGUSR2.
    all.does([TGKILL, with_a_third(1, usr2.get().into()), 2]);
    all.comes_to(THIRD);
    all.finds_at(HANDLED, 0);
    all.finds_at(HANDLED + 8, 2);
    // SIGUSR1 is still pending for Thread 1 alone; unblocking it runs handler1.
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), bit(usr1));
    all.puts(&[bit(usr1)]);
    all.does(let_through(TAKES));
    all.finds_at(HANDLED, 1);
    all.ends();

    alone("threads::a_signal_goes_to_its_thread", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND, THIRD]);
        assert_eq!(end, EXITED, "each thread took its own signal");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// Unblocking a signal via `rt_sigprocmask` checks `for_process` as well as `for_thread`.
#[test]
fn unblocking_finds_process_signals() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);

    let begins = all.here();
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.puts(&[bit(usr1)]);
    all.does(hold_back(TAKES, 0));
    all.does([KILL, 1, usr1.get().into()]);
    all.finds_at(HANDLED, 0);
    all.puts(&[bit(usr1)]);
    all.does(let_through(TAKES));
    all.finds_at(HANDLED, 1);
    all.ends();

    alone("threads::unblocking_finds_process_signals", || {
        let mut one = OneByOne::on(linux_with(1));
        let (end, gaps) = one.goes_through(&all, begins, &[]);
        assert_eq!(end, EXITED, "unblocking took the waiting signal");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// `fork` looks only at its caller's own signals and unblocked process signals (N6): a sibling holding a pending signal does not
/// block or livelock `fork`.
/// No mistake: checks N6 (copy ignores a sibling's pending signal) alongside the per-thread queue mistakes.
#[test]
fn fork_beside_siblings_pending_signal() {
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);

    // Thread 2: unblocks SIGUSR1, is held at FIRST (so SIGUSR1 stays pending and unblocked for Thread 2), then handles it and exits.
    let second_takes = TAKES + 16;
    let second = all.here();
    all.0.push(Step::Store(second_takes.into(), bit(usr1)));
    all.does(let_through(second_takes));
    all.comes_to(FIRST);
    all.is_told(GETTID, 2);
    all.leaves();

    let child = all.here();
    all.ends();

    // Thread 1: blocks SIGUSR1, spawns Thread 2, sends SIGUSR1 to Thread 2 (and process), and forks while Thread 2 still holds it pending.
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.puts(&[bit(usr1)]);
    all.does(hold_back(TAKES, 0));
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.comes_to(SECOND);
    all.does([TGKILL, with_a_third(1, usr1.get().into()), 2]);
    all.forks(child, 3);
    all.waits_for_a_good_one(3);
    all.ends();

    alone("threads::fork_beside_siblings_pending_signal", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[SECOND, FIRST]);
        assert_eq!(
            end, EXITED,
            "fork succeeded beside sibling's pending signal"
        );
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// Process-wide signal delivery and `SIG_IGN` `for_thread` clearing scan across >64 threads in 64-thread portions (N7, N9).
/// No mistake: exercises 64-thread portioned delivery and SIG_IGN clearing across >64 threads (N7, N9).
#[test]
fn portioned_delivery_over_many_threads() {
    const WORKERS: u32 = 68;
    let bit = |signal: Signal| 1u64 << (signal.get() - 1);
    let usr1 = Signal::SIGUSR1;
    let usr2 = Signal::SIGUSR2;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);

    // 68 worker threads: inherit SIGUSR1 | SIGUSR2 blocked, sleep on futex WORD until woken.
    let worker = all.here();
    all.does(futex(WORD, WAIT | PRIVATELY, 0));
    all.leaves();

    // Last thread (TID 70, past the first 64-thread portion!): unblocks SIGUSR1, sleeps in pause, verifies handler ran,
    // and verifies SIG_IGN cleared SIGUSR2 from its for_thread (N9).
    let last_takes = TAKES + 16;
    let last_thread = all.here();
    all.0.push(Step::Store(last_takes.into(), bit(usr1)));
    all.does(let_through(last_takes));
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.finds_at(HANDLED, 1);
    let last_gives = GIVES + 16;
    all.does([RT_SIGPENDING, last_gives.into(), SET.into()]);
    all.finds_at(last_gives.into(), 0);
    all.leaves();

    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(WORD.into(), 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.puts(&[bit(usr1) | bit(usr2)]);
    all.does(hold_back(TAKES, 0));
    // Spawn 68 workers in a compact loop so the fake-CPU program fits in 1 page.
    let last_spawned = WORD + 8;
    let spawn_loop = all.here();
    all.0.push(Step::Call([
        CLONE,
        with_a_third(A_THREAD | TELLS_PARENT, last_spawned),
        0,
    ]));
    all.0.push(Step::Call([GETTID, 0, 0]));
    all.0.push(Step::Until {
        back: all.here().0 - worker.0,
        n: 1,
    });
    all.0.push(Step::Load(last_spawned.into()));
    all.0.push(Step::Until {
        back: all.here().0 - spawn_loop.0,
        n: u64::from(1 + WORKERS),
    });
    let last_tid = 2 + WORKERS;
    all.adds_on_stack(last_thread, last_tid, NUMBER, (FAR as u32) + 0x800);
    all.comes_to(FIRST);
    // Queue SIGUSR2 directly to the last thread (past 64!), then ignore SIGUSR2 -> clears for_thread in portions (N9).
    all.does([TGKILL, with_a_third(1, usr2.get().into()), last_tid.into()]);
    all.puts(&[1, 0, 0, 0]);
    all.does(action(usr2, TAKES, 0));
    // Send SIGUSR1 to the process -> scans past the 68 blocked threads in 64-thread portions and wakes last_thread!
    all.does([KILL, 1, usr1.get().into()]);
    all.comes_to(SECOND);
    all.finds_at(HANDLED, 1);
    all.0.push(Step::Store(WORD.into(), 1));
    all.asks(futex(WORD, WAKE | PRIVATELY, WORKERS), so_many(WORKERS));
    all.ends();

    alone("threads::portioned_delivery_over_many_threads", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[FIRST, SECOND]);
        assert_eq!(end, EXITED, "portioned delivery reached thread past 64");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// A second thread's number names its process for `kill`, `tkill`, `tgkill` (with the right process), `getpgid`, `getsid`,
/// `prlimit64`, `get_robust_list` (including non-dumpable self vs another process), and `sched_getaffinity`. For `setpgid` it is
/// `EINVAL` (even when the process is not a session leader), and for `wait4` and `waitid` it is `ECHILD`. Once that thread leaves,
/// every one of those calls says `ESRCH` even while its process lives on.
#[test]
fn a_threads_number_names_its_process() {
    const CPUS: u32 = 3;
    const PR_SET_DUMPABLE: u64 = 4;
    const P_PID: u32 = 1;
    const WNOHANG: u32 = 1;
    const WEXITED: u32 = 4;
    const ROBUST: u64 = 0x5678;
    const AFFINITY_LEN: u64 = 8;
    // Separate from `NUMBER = GIVES`, so the child's thread-exit word never collides with `GIVES`.
    let out = GIVES + 0x80;
    let prlimit =
        |who: u32, new: u32| [PRLIMIT64, with_a_third(who, new), with_a_fourth(CORE, out)];
    let robust_list = |who: u32| [GET_ROBUST_LIST, with_a_third(who, out + 8), out.into()];
    let affinity = |who: u32| [SCHED_GETAFFINITY, with_a_third(who, out), AFFINITY_LEN];
    let pid_ans = |n: u32| Answer::from(Pid::new(n).expect("a pid"));
    let bytes_ans = Answer::from(ByteCount::capped(AFFINITY_LEN as usize));
    let mut all = Family::new();
    // Child's second thread (`tid = 3` of child process `pid = 2`).
    let second = all.here();
    all.comes_to(FIRST);
    // On Linux each thread has its own robust list (per-thread storage comes in L10 / 4.6); set the same list here too.
    all.does([SET_ROBUST_LIST, ROBUST, 24]);
    all.asks([SETPGID, 3, 0], Errno::EINVAL.into());
    all.does([SETPGID, 0, 0]);
    all.asks([GETPGID, 3, 0], pid_ans(2));
    all.asks([GETPGID, 0, 0], pid_ans(2));
    all.asks([GETSID, 3, 0], pid_ans(1));
    all.comes_to(FOURTH);
    // Child is non-dumpable now; own threads still read its robust list by either thread's number.
    for who in [2, 3] {
        all.does(robust_list(who));
        all.finds_at(out.into(), ROBUST);
        all.finds_at((out + 8).into(), 24);
    }
    all.comes_to(SEVENTH);
    all.leaves();

    // Child's first thread (`pid = 2`, `tid = 2`).
    let child = all.here();
    all.puts(&[3, 9]);
    all.does(prlimit(0, TAKES));
    all.does([SET_ROBUST_LIST, ROBUST, 24]);
    all.adds(second, 3, NUMBER);
    // While `tid = 3` is held at `FIRST`, child is still in pgid 1 (not a session leader).
    all.asks([SETPGID, 3, 0], Errno::EINVAL.into());
    all.asks([SETPGID, 0, 3], Errno::EPERM.into());
    all.asks([GETPGID, 3, 0], pid_ans(1));
    all.asks([GETSID, 3, 0], pid_ans(1));
    all.comes_to(THIRD);
    // Make child non-dumpable, then check own sibling's robust list.
    all.does([PRCTL, PR_SET_DUMPABLE, 0]);
    all.does(robust_list(3));
    all.finds_at(out.into(), ROBUST);
    all.finds_at((out + 8).into(), 24);
    all.comes_to(SIXTH);
    all.finds_at(NUMBER.into(), 0);
    all.ends();

    // Parent (`pid = 1`).
    let begins = all.here();
    all.forks(child, 2);
    all.comes_to(SECOND);
    // Child's `tid = 3` is alive, in pgid 2, dumpable = 1.
    all.asks([GETPGID, 3, 0], pid_ans(2));
    all.asks([GETSID, 3, 0], pid_ans(1));
    all.asks([SETPGID, 3, 0], Errno::EINVAL.into());
    all.asks([WAIT4, with_a_third(3, WNOHANG), 0], Errno::ECHILD.into());
    all.asks(
        [
            WAITID,
            with_a_third(P_PID, 0),
            with_a_fourth(3, WEXITED | WNOHANG),
        ],
        Errno::ECHILD.into(),
    );
    all.puts(&[4, 8]);
    all.does(prlimit(3, TAKES));
    all.finds_at(out.into(), 3);
    all.finds_at((out + 8).into(), 9);
    all.does(prlimit(2, 0));
    all.finds_at(out.into(), 4);
    all.finds_at((out + 8).into(), 8);
    all.does(robust_list(3));
    all.finds_at(out.into(), ROBUST);
    all.finds_at((out + 8).into(), 24);
    all.asks(affinity(3), bytes_ans);
    all.finds_at(out.into(), (1 << CPUS) - 1);
    all.does([KILL, 3, 0]);
    all.does([TKILL, 3, 0]);
    all.asks([TKILL, 3, 65], Errno::EINVAL.into());
    all.does([TGKILL, with_a_third(2, 0), 3]);
    all.asks([TGKILL, with_a_third(2, 65), 3], Errno::EINVAL.into());
    all.asks([TGKILL, with_a_third(3, 0), 3], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(3, 65), 3], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(3, 0), 2], Errno::ESRCH.into());
    all.asks([TGKILL, with_a_third(1, 0), 3], Errno::ESRCH.into());
    all.comes_to(FIFTH);
    // Child is now non-dumpable; parent hears EPERM for child's second thread.
    all.asks(robust_list(3), Errno::EPERM.into());
    all.comes_to(EIGHTH);
    // Child's `tid = 3` has exited while process 2 still lives; every call says ESRCH.
    for call in [
        [GETPGID, 3, 0],
        [GETSID, 3, 0],
        [SETPGID, 3, 0],
        prlimit(3, 0),
        robust_list(3),
        affinity(3),
        [KILL, 3, 0],
        [TKILL, 3, 0],
        [TKILL, 3, 65],
        [TGKILL, with_a_third(2, 0), 3],
    ] {
        all.asks(call, Errno::ESRCH.into());
    }
    all.waits_for_a_good_one(2);
    all.ends();

    alone("threads::a_threads_number_names_its_process", || {
        let order = [FIRST, SECOND, THIRD, FOURTH, FIFTH, SEVENTH, EIGHTH, SIXTH];
        let mut one = OneByOne::on(linux_with(CPUS));
        let (end, gaps) = one.goes_through(&all, begins, &order);
        assert_eq!(end, EXITED, "what a second thread's number names");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// `kill`, `tkill`, and `tgkill` with a child's second thread's number each end that process with the signal (`SLICE4.md` 4.8).
#[test]
fn a_signal_to_a_second_thread_ends_its_process() {
    alone(
        "threads::a_signal_to_a_second_thread_ends_its_process",
        || {
            let calls = [
                ("kill", [KILL, 3, SIGTERM]),
                ("tkill", [TKILL, 3, SIGTERM]),
                ("tgkill", [TGKILL, with_a_third(2, SIGTERM as u32), 3]),
            ];
            let mut one = OneByOne::on(linux_with(2));
            for (name, send_sig) in calls {
                let mut all = Family::new();
                let second = all.here();
                all.does(futex(WORD, WAIT, 0));
                all.leaves();
                let child = all.here();
                all.0.push(Step::Store(WORD.into(), 0));
                all.adds(second, 3, NUMBER);
                all.joins(3, NUMBER);
                all.ends();
                let begins = all.here();
                all.forks(child, 2);
                all.comes_to(FIRST);
                all.does(send_sig);
                all.waits_for_one_that(2, SIGTERM);
                all.ends();
                let (end, gaps) = one.goes_through(&all, begins, &[FIRST]);
                assert_eq!(end, EXITED, "{name} to a second thread ends its process");
                assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten ({name})");
            }
            stop(one.host);
        },
    )
}
/// One CPU, clock stopped: two threads doing `N` `sched_yield`s each produce exactly `2 * N`
/// `Count::GaveWay` switches with 0 slice ends, and forcing `k` 3 ms slice ends during the loop
/// costs at most `k` give-ways (`2 * N - k <= GaveWay <= 2 * N`, `SliceEnd == k`).
///
/// No mistake: holds the exact `2 * N` yield cost and the `2 * N - SliceEnd <= GaveWay <= 2 * N`
/// bound used by `a_yield_costs_exactly_this` on real/soft CPUs.
#[test]
fn a_yield_costs_two_switches_and_each_slice_end_costs_at_most_one() {
    const N: u64 = 5;
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    alone(
        "threads::a_yield_costs_two_switches_and_each_slice_end_costs_at_most_one",
        || {
            const HOLDS: [u64; 2] = [FIRST, FIRST + 16];
            let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
            for (job, forced) in (1u32..).zip([0u64, 1, 2]) {
                let mut all = Family::new();
                let child = all.here();
                // Fault in the page containing HOLDS before the loop so HOLDS never page-fault there.
                all.0.push(Step::Load(SECOND));
                for round in 0..N {
                    if let Some(&at) = HOLDS.get(round as usize).filter(|_| round < forced) {
                        all.comes_to(at);
                    }
                    all.does([SCHED_YIELD, 0, 0]);
                }
                all.ends();
                let begins = all.here();
                all.0.push(Step::Load(SECOND));
                all.forks(child, 2);
                for _ in 0..N {
                    all.does([SCHED_YIELD, 0, 0]);
                }
                all.waits_for_a_good_one(2);
                all.ends();

                let before = host.counts();
                for &at in &HOLDS[..forced as usize] {
                    host.hold(at);
                }
                launch_linux(&mut host, job, [0; 3], &program(&all.0, begins.0));
                slow.serve(&mut host, |_, _| ());
                for &at in &HOLDS[..forced as usize] {
                    only_one_is_at(&host, at);
                    assert_eq!(host.ring_due(), 0, "no alarm due before SLICE");
                    host.time_passes(Ticks(SLICE.0 - 1));
                    assert_eq!(host.ring_due(), 0, "no alarm due at SLICE-1");
                    host.time_passes(Ticks(1));
                    assert_eq!(host.ring_due(), 1, "forced slice alarm due");
                    host.let_go(at);
                    slow.serve(&mut host, |_, _| ());
                }
                assert_eq!(slow.news.last(), Some(&(job, EXITED)), "parent exited");
                let after = host.counts();
                let gave = after[Count::GaveWay as usize] - before[Count::GaveWay as usize];
                let slices = after[Count::SliceEnd as usize] - before[Count::SliceEnd as usize];
                assert_eq!(slices, forced, "forced={forced}: SliceEnd");
                assert_eq!(
                    gave,
                    2 * N - forced,
                    "forced={forced}: expected 2*N - forced = {} GaveWay, got {gave}",
                    2 * N - forced
                );
                assert!(
                    gave <= 2 * N && gave + slices >= 2 * N,
                    "forced={forced}: bound violated (GaveWay={gave}, SliceEnd={slices})"
                );
            }
            stop(host);
        },
    )
}
/// A parent pins itself to CPU 0, forks a child, and reads the child's affinity with `sched_getaffinity`.
/// The answer is the child's mask (`1`, CPU 0 only), not all CPUs (`3`).
#[test]
fn a_childs_affinity_is_read_by_its_parent() {
    const SET_AFFINITY: u64 = 203;
    const GET_AFFINITY: u64 = 204;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(FIRST);
    all.ends();
    let begins = all.here();
    all.0.push(Step::Store(OWN, 1));
    all.asks([SET_AFFINITY, with_a_third(0, OWN as u32), 8], ().into());
    all.forks(child, 2);
    all.0.push(Step::Store(OWN, 0));
    all.0
        .push(Step::Call([GET_AFFINITY, with_a_third(0, OWN as u32), 8]));
    all.finds_at(OWN, 1);
    all.0.push(Step::Store(OWN, 0));
    all.0
        .push(Step::Call([GET_AFFINITY, with_a_third(2, OWN as u32), 8]));
    all.finds_at(OWN, 1);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::a_childs_affinity_is_read_by_its_parent", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
        stop(host)
    })
}
/// A child computes on CPU 1, and its parent, which may only have CPU 0, sends it there. The child is held in its own code, so its CPU
/// can't put it down yet. The parent's call returns only once it has, and both are on CPU 0 then.
#[test]
fn whoever_moves_another_one_waits_until_it_has_gone() {
    let mut all = Family::new();
    let child = all.here();
    all.may_run_on(0, 0b10);
    all.comes_to(FIRST);
    all.is_on(0);
    all.ends();
    let begins = all.here();
    all.may_run_on(0, 0b01);
    all.forks(child, 2);
    // The child may wait for this CPU, and we hold that at the next place. So it goes first, and to the other CPU.
    all.does([SCHED_YIELD, 0, 0]);
    all.comes_to(SECOND);
    all.may_run_on(2, 0b01);
    all.comes_to(THIRD);
    all.is_on(0);
    all.runs_where(0, 0b01);
    all.waits_for_a_good_one(2);
    all.ends();
    alone(
        "threads::whoever_moves_another_one_waits_until_it_has_gone",
        || {
            let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
            [FIRST, SECOND, THIRD]
                .into_iter()
                .for_each(|at| host.hold(at));
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let mut places: Vec<_> = host.held().iter().map(|(_, at)| *at).collect();
            places.sort();
            assert_eq!(places, [FIRST, SECOND], "both compute");
            let before = host.counts();
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                host.held(),
                [(CpuId(1), FIRST)],
                "the call is over, and the other one is still there"
            );
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            let after = host.counts();
            let left = after[Count::LeftCpu as usize] - before[Count::LeftCpu as usize];
            assert_eq!(left, 3, "it leaves, and the caller goes there and back");
            host.let_go(THIRD);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(1, EXITED)), "how the parent ended");
            stop(host)
        },
    )
}
/// Process 3 is killed while it says where process 2 may run. That one is held in its own code, so its CPU can't put it down. Process 3
/// doesn't wait for that any more, and ends. Each has a CPU of its own, so nobody waits for anything else.
#[test]
fn whoever_is_killed_waits_for_no_other_thread() {
    const THIRD: u64 = SECOND + 8;
    const FOURTH: u64 = SECOND + 16;
    const FIFTH: u64 = SECOND + 24;
    const CPUS: u64 = SECOND + 32;
    let mut all = Family::new();
    let other = all.here();
    all.may_run_on(0, 0b010);
    all.comes_to(FIRST);
    all.ends();
    let caller = all.here();
    all.may_run_on(0, 0b001);
    all.comes_to(SECOND);
    all.0
        .push(Step::Call([SET_AFFINITY, with_a_third(2, CPUS as u32), 8]));
    all.ends();
    let begins = all.here();
    all.may_run_on(0, 0b100);
    all.0.push(Step::Store(CPUS, 0b001));
    for (child, number) in [(other, 2), (caller, 3)] {
        all.forks(child, number);
        // The child waits for this CPU, and we hold that at the next place. So it goes first, and to its own.
        all.does([SCHED_YIELD, 0, 0]);
    }
    all.comes_to(THIRD);
    all.asks([KILL, 3, SIGKILL], ().into());
    all.comes_to(FOURTH);
    all.waits_for_one_that(3, SIGKILL);
    all.comes_to(FIFTH);
    all.waits_for_a_good_one(2);
    all.ends();
    alone(
        "threads::whoever_is_killed_waits_for_no_other_thread",
        || {
            let (mut host, mut slow) = (linux_then(3), Slow::new(PAGE));
            [FIRST, SECOND, THIRD, FOURTH, FIFTH]
                .into_iter()
                .for_each(|at| host.hold(at));
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            let are = |at: [u64; 3]| [0, 1, 2].map(|cpu: u32| (CpuId(cpu), at[cpu as usize]));
            assert_eq!(
                host.held(),
                are([SECOND, FIRST, THIRD]),
                "all three compute"
            );
            // The kernel stops there too, once it reads which CPUs process 2 gets.
            host.hold(CPUS);
            host.let_go(SECOND);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(host.held(), are([CPUS, FIRST, THIRD]), "it is in its call");
            host.let_go(THIRD);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                host.held(),
                are([CPUS, FIRST, FOURTH]),
                "it is killed there"
            );
            host.let_go(CPUS);
            host.let_go(FOURTH);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                host.held(),
                [(CpuId(1), FIRST), (CpuId(2), FIFTH)],
                "it has ended, and the other one is still there"
            );
            host.let_go(FIRST);
            host.let_go(FIFTH);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "how the first one ended"
            );
            stop(host)
        },
    )
}
/// A child that may only have CPU 0 has ended, and nobody has waited for it. It still may, and gets another CPU instead.
#[test]
fn whoever_has_ended_keeps_its_cpus() {
    let mut all = Family::new();
    let child = all.here();
    all.may_run_on(0, 0b01);
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    // Its parent is held at the next place, and mustn't have the child's CPU there, or that one never ends.
    all.may_run_on(0, 0b10);
    all.comes_to(FIRST);
    // Other CPUs than the child gets, or nobody would notice if the call changed the caller's too.
    all.may_run_on(0, 0b11);
    all.runs_where(2, 0b01);
    all.may_run_on(2, 0b10);
    all.runs_where(2, 0b10);
    all.runs_where(0, 0b11);
    all.waits_for_a_good_one(2);
    all.0.push(Step::Store(OWN, 0b01));
    all.asks(
        [SET_AFFINITY, with_a_third(2, OWN as u32), 8],
        Errno::ESRCH.into(),
    );
    all.ends();
    alone("threads::whoever_has_ended_keeps_its_cpus", || {
        let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
        host.hold(FIRST);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        // Everything else is over now, and so is the child.
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "it has other CPUs than before"
        );
        stop(host)
    })
}
/// A process goes on without its first thread, and that one could only run on CPU 0. The process's number still says so, and gets other
/// CPUs. Whoever asks keeps its own.
#[test]
fn a_first_thread_that_has_gone_keeps_its_cpus() {
    let mut all = Family::new();
    let second = all.here();
    // It is held at the next place, and mustn't have the first one's CPU there, or that one never goes.
    all.may_run_on(0, 0b10);
    all.comes_to(FIRST);
    all.runs_where(1, 0b01);
    all.may_run_on(1, 0b11);
    all.runs_where(1, 0b11);
    all.runs_where(0, 0b10);
    all.ends();
    let begins = all.here();
    all.may_run_on(0, 0b01);
    all.adds(second, 2, NUMBER);
    all.leaves();
    alone(
        "threads::a_first_thread_that_has_gone_keeps_its_cpus",
        || {
            let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
            host.hold(FIRST);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            // Everything else is over now, and so is the first thread.
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "the first thread has other CPUs than before"
            );
            stop(host)
        },
    )
}
const SET_AFFINITY: u64 = 203;
const GET_AFFINITY: u64 = 204;
const GET_CPU: u64 = 309;
impl Family {
    /// This thread, or the caller if it's 0, may run on these CPUs from now on.
    fn may_run_on(&mut self, who: u32, cpus: u64) {
        self.0.push(Step::Store(OWN, cpus));
        self.asks([SET_AFFINITY, with_a_third(who, OWN as u32), 8], ().into())
    }
    /// It hears that this thread may run on these.
    fn runs_where(&mut self, who: u32, cpus: u64) {
        self.0.push(Step::Store(OWN, 0));
        let get = [GET_AFFINITY, with_a_third(who, OWN as u32), 8];
        self.0.push(Step::Call(get));
        self.finds_at(OWN, cpus)
    }
    fn is_on(&mut self, cpu: u64) {
        self.0.push(Step::Store(OWN, u64::MAX << 32));
        self.asks([GET_CPU, OWN, 0], ().into());
        self.finds_at(OWN, cpu | u64::MAX << 32)
    }
}
/// One CPU, clock moved by hand: one thread yields just before its slice ends, beside one that computes.
/// Each turn gets a whole slice, so both threads receive comparable CPU time.
#[test]
fn each_turn_is_a_whole_slice() {
    const SLICE: u64 = 3 * FakeCpu::HZ / 1000;
    const COMPUTES: u64 = SECOND;
    const YIELDS: u64 = SECOND + 8;
    let mut all = Family::new();
    let child = all.here();
    all.comes_to(COMPUTES);
    all.0.push(Step::Until { back: 1, n: 1 });
    let begins = all.here();
    // Fault the page before fork so neither thread faults inside the loop.
    all.0.push(Step::Store(COMPUTES, 0));
    all.0.push(Step::Store(YIELDS, 0));
    all.forks(child, 2);
    all.comes_to(YIELDS);
    all.0.push(Step::Call([SCHED_YIELD, 0, 0]));
    all.0.push(Step::Until { back: 2, n: 1 });
    alone("threads::each_turn_is_a_whole_slice", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(COMPUTES);
        host.hold(YIELDS);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        let mut time = [0u64; 2];
        let mut left = SLICE;
        for _ in 0..100 {
            let at = host.held()[0].1;
            let runs = if at == YIELDS {
                left.saturating_sub(SLICE / 100).max(1)
            } else {
                left.max(1)
            };
            host.time_passes(Ticks(runs));
            time[usize::from(at == YIELDS)] += runs;
            left = left.saturating_sub(runs);
            let rang = host.ring_due();
            let reset = rang != 0
                || left == 0
                || (at == COMPUTES && host.held().iter().any(|(_, p)| *p == COMPUTES));
            if reset {
                left = SLICE;
            }
            host.let_one_pass(at);
            slow.serve(&mut host, |_, _| ());
        }
        assert!(
            time[0] * 2 >= time[1] && time[1] * 2 >= time[0],
            "each turn gets a fair share: computes={} ticks, yields={} ticks (slice={SLICE})",
            time[0],
            time[1]
        );
        carrick_ladder::hosted::stop_beside(&mut host);
        host.let_go(COMPUTES);
        host.let_go(YIELDS);
        slow.serve(&mut host, |_, _| ());
        host.wait_for_the_end()
    })
}
/// One CPU, clock stopped: two processes pass a byte to and fro through pipes 200 times.
/// An alarm that rings earlier than needed stays, so the entire run writes at most one alarm.
#[test]
fn a_pipe_writes_no_extra_alarm() {
    const TIMES: u64 = 200;
    let mut all = Family::new();
    let child = all.here();
    all.0.push(Step::Call([READ, with_a_third(3, 1), OWN]));
    all.0.push(Step::Call([WRITE, with_a_third(6, 1), OWN]));
    all.0.push(Step::Repeat {
        back: 2,
        times: TIMES - 1,
    });
    all.ends();
    let begins = all.here();
    all.pipes(OWN, 0, [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    all.forks(child, 2);
    all.0.push(Step::Call([WRITE, with_a_third(4, 1), OWN]));
    all.0.push(Step::Call([READ, with_a_third(5, 1), OWN]));
    all.0.push(Step::Repeat {
        back: 2,
        times: TIMES - 1,
    });
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::a_pipe_writes_no_extra_alarm", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        let before = host.counts()[Count::Alarm as usize];
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(slow.news.last(), Some(&(1, EXITED)));
        let alarms = host.counts()[Count::Alarm as usize] - before;
        // The fork sets it, and nobody needs another one: neither the 200 rounds nor the CPU that goes to sleep.
        assert_eq!(alarms, 1, "pipe rounds write one alarm");
        stop(host)
    })
}
/// One CPU, and a clock that stands still. A program forks and waits for its child, so the CPU sets an alarm for the end of a turn. Then all
/// have ended and the CPU sleeps, over and over. The alarm stays, and the next program needs no other. It rings once for nothing, and
/// after that there is none.
#[test]
fn an_idle_cpu_keeps_its_alarm() {
    const SLICE: Ticks = Ticks(3 * FakeCpu::HZ / 1000);
    const ROUNDS: u32 = 20;
    let mut all = Family::new();
    let child = all.here();
    all.ends();
    let begins = all.here();
    all.forks(child, 2);
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::an_idle_cpu_keeps_its_alarm", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        let so_far = |host: &Host| host.counts()[Count::Alarm as usize];
        let before = so_far(&host);
        let alarms = |host: &Host| so_far(host) - before;
        for round in 1..=ROUNDS {
            launch_linux(&mut host, round, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            assert_eq!(slow.news.last(), Some(&(round, EXITED)));
        }
        assert_eq!(
            alarms(&host),
            1,
            "alarms for {ROUNDS} programs and as many sleeps"
        );
        host.time_passes(SLICE);
        assert_eq!(host.ring_due(), 1, "the alarm that stayed");
        slow.serve(&mut host, |_, _| ());
        host.time_passes(Ticks(10 * SLICE.0));
        assert_eq!(host.ring_due(), 0, "it rings once");
        assert_eq!(alarms(&host), 1, "an idle CPU sets no alarm");
        stop(host)
    })
}
/// One CPU, and its old alarm rings after 3 ms. Meanwhile a program sleeps for 10 ms. The old alarm comes first and wakes nobody, the CPU
/// sets another one then, and the program goes on in time.
#[test]
fn an_old_alarm_before_a_sleepers_time() {
    const MS: u64 = FakeCpu::HZ / 1000;
    let mut forks = Family::new();
    let child = forks.here();
    forks.ends();
    let forks_begins = forks.here();
    forks.forks(child, 2);
    forks.waits_for_a_good_one(2);
    forks.ends();
    let mut sleeps = Family::new();
    let sleeps_begins = sleeps.here();
    sleeps.puts(&[0, 10_000_000]);
    sleeps.does([super::sleeping::NANOSLEEP, TAKES.into(), 0]);
    sleeps.ends();
    alone("threads::an_old_alarm_before_a_sleepers_time", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        let before = host.counts()[Count::Alarm as usize];
        launch_linux(&mut host, 1, [0; 3], &program(&forks.0, forks_begins.0));
        slow.serve(&mut host, |_, _| ());
        launch_linux(&mut host, 2, [0; 3], &program(&sleeps.0, sleeps_begins.0));
        slow.serve(&mut host, |_, _| ());
        let mut rang = Vec::new();
        for ms in 1..=12 {
            host.time_passes(Ticks(MS));
            if host.ring_due() == 1 {
                rang.push(ms)
            }
            slow.serve(&mut host, |_, _| ());
            let is_over = slow.news.contains(&(2, EXITED));
            assert_eq!(is_over, ms >= 10, "whether it's over after {ms} ms");
        }
        assert_eq!(rang, [3, 10], "when an alarm rang");
        let alarms = host.counts()[Count::Alarm as usize] - before;
        assert_eq!(alarms, 2, "alarms");
        stop(host)
    })
}
/// A second thread pins itself to CPU 0 while the first thread may use both CPUs.
/// The first thread asks `sched_getaffinity` for the sibling's TID and gets CPU 0 only,
/// while its own mask remains both CPUs.
#[test]
fn a_siblings_affinity_is_read_by_the_first_thread() {
    const SET_AFFINITY: u64 = 203;
    const GET_AFFINITY: u64 = 204;
    let mut all = Family::new();
    let sibling = all.here();
    all.0.push(Step::Store(OWN, 1));
    all.asks([SET_AFFINITY, with_a_third(0, OWN as u32), 8], ().into());
    all.moves(WRITE, [4, 1], OWN + 16, bytes(1));
    all.comes_to(FIRST);
    all.leaves();
    let begins = all.here();
    all.pipes(OWN + 24, 0, [3, 4]);
    all.adds(sibling, 2, NUMBER);
    all.moves(READ, [3, 1], OWN + 16, bytes(1));
    all.0.push(Step::Store(OWN + 8, 0));
    all.0.push(Step::Call([
        GET_AFFINITY,
        with_a_third(2, (OWN + 8) as u32),
        8,
    ]));
    all.finds_at(OWN + 8, 1);
    all.0.push(Step::Store(OWN + 8, 0));
    all.0.push(Step::Call([
        GET_AFFINITY,
        with_a_third(0, (OWN + 8) as u32),
        8,
    ]));
    all.finds_at(OWN + 8, 3);
    all.joins(2, NUMBER);
    all.ends();
    alone(
        "threads::a_siblings_affinity_is_read_by_the_first_thread",
        || {
            let (mut host, mut slow) = (linux_then(2), Slow::new(PAGE));
            host.hold(FIRST);
            launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
            slow.serve(&mut host, |_, _| ());
            only_one_is_at(&host, FIRST);
            host.let_go(FIRST);
            slow.serve(&mut host, |_, _| ());
            assert_eq!(
                slow.news.last(),
                Some(&(1, EXITED)),
                "how the process ended"
            );
            stop(host)
        },
    )
}
/// One CPU, clock stopped: a child with 1,000 open descriptors to a pipe's write end exits after
/// its slice is over while its parent waits for the CPU. The parent runs before the child finishes
/// closing all its descriptors, so a non-blocking read sees `EAGAIN` rather than EOF.
#[test]
fn an_ending_process_gives_way_to_a_waiter() {
    const SLICE: u64 = 3 * FakeCpu::HZ / 1000;
    let mut all = Family::new();
    let child = all.here();
    all.asks([CLOSE, 3, 0], ().into());
    all.asks([CLOSE, 5, 0], ().into());
    all.0.push(Step::Call([DUP, 4, 0]));
    all.0.push(Step::Repeat {
        back: 1,
        times: 999,
    });
    // Pre-fault the page containing THIRD before holding at THIRD.
    all.0.push(Step::Store(THIRD + 16, 0));
    // Wake the parent so it enters the run queue and arms the slice.
    all.moves(WRITE, [6, 1], OWN, bytes(1));
    all.comes_to(THIRD);
    all.ends();
    let begins = all.here();
    all.pipes(OWN, NONBLOCK.into(), [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    alone_with_its_cpu(&mut all);
    all.forks(child, 2);
    all.asks([CLOSE, 4, 0], ().into());
    all.asks([CLOSE, 6, 0], ().into());
    all.moves(READ, [5, 1], OWN, bytes(1));
    all.comes_to(SECOND);
    all.asks([READ, with_a_third(3, 1), OWN], Errno::EAGAIN.into());
    all.waits_for_a_good_one(2);
    all.ends();
    alone("threads::an_ending_process_gives_way_to_a_waiter", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        host.hold(THIRD);
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, FIRST);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        only_one_is_at(&host, THIRD);
        host.time_passes(Ticks(SLICE));
        host.let_go(THIRD);
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "the waiter ran before the end was over"
        );
        stop(host)
    })
}

/// One CPU, clock stopped: a thread with 40 children goes after its slice is over, while the first thread waits for the CPU. All of them get
/// another thread, 16 in one hold. The first thread runs before that is over.
///
/// The last child shows it. Its parent's end kills it, and whoever is killed has the CPU before all others, to end at once. The first thread finds it
/// alive.
#[test]
fn a_thread_with_many_children_gives_way() {
    let sees = |_: &mut Family| ();
    let sorted = "how the other thread ended, which has the CPU before all of them are its own";
    alone("threads::a_thread_with_many_children_gives_way", || {
        while_children_are_sorted(sees, sorted)
    })
}
/// While a leaving thread's children get another parent, and one of them hasn't got its signal yet, everybody finds that thread, whichever way they
/// ask: by a signal, by where it may run, or by its clock. Its number and the thread go at once, after that signal.
#[test]
fn a_leaving_threads_number_goes_for_all_at_once() {
    const LEN: u64 = 8;
    let sees = |all: &mut Family| {
        let its = with_a_third(2, GIVES);
        all.asks([TGKILL, with_a_third(1, 0), 2], ().into());
        all.asks(
            [SCHED_GETAFFINITY, its, LEN],
            ByteCount::capped(LEN as usize).into(),
        );
        all.asks([SCHED_SETAFFINITY, its, LEN], ().into());
        all.asks([CLOCK_GETTIME, clock_of(2), GIVES.into()], ().into())
    };
    alone(
        "threads::a_leaving_threads_number_goes_for_all_at_once",
        || while_children_are_sorted(sees, "who finds the thread's number"),
    )
}
/// The second thread leaves its children, and the first one does this in the middle of it. Then it looks whether that was so.
fn while_children_are_sorted(sees: impl FnOnce(&mut Family), ends_well: &str) {
    const SLICE: u64 = 3 * FakeCpu::HZ / 1000;
    const CHILDREN: u32 = 40;
    const LAST: u32 = 3 + CHILDREN;
    const PR_SET_PDEATHSIG: u64 = 1;
    const WNOHANG: u32 = 1;
    let mut all = Family::new();
    let child = all.here();
    all.asks([CLOSE, 6, 0], ().into());
    all.moves(READ, [5, 1], OWN, bytes(0));
    all.ends();
    let last = all.here();
    all.asks([CLOSE, 6, 0], ().into());
    all.asks([PRCTL, PR_SET_PDEATHSIG, SIGKILL], ().into());
    all.moves(READ, [5, 1], OWN, bytes(0));
    all.ends();
    let second = all.here();
    for n in 3..LAST {
        all.forks(child, n)
    }
    all.forks(last, LAST);
    // The forks have made this page common, and the kernel clears the thread's number in it. It's its own again before the test holds the
    // thread at `THIRD`, so that no fault gives way before the children go.
    all.0.push(Step::Store(THIRD + 16, 0));
    // The host answers all that it was asked while the thread stands there. This call takes that interrupt, and all children have their turn.
    all.comes_to(FIRST);
    all.is_told(GETTID, 2);
    // The first thread is ready from now on.
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    all.comes_to(THIRD);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.pipes(OWN, 0, [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.moves(READ, [3, 1], OWN, bytes(1));
    sees(&mut all);
    // If the sorting were over, that child would have been killed, and have ended before this thread had the CPU.
    all.asks([WAIT4, with_a_third(LAST, WNOHANG), 0], ().into());
    all.waits_for_one_that(LAST, SIGKILL);
    all.ends();
    let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
    host.hold(FIRST);
    host.hold(THIRD);
    launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, FIRST);
    host.let_go(FIRST);
    slow.serve(&mut host, |_, _| ());
    only_one_is_at(&host, THIRD);
    host.time_passes(Ticks(SLICE));
    host.let_go(THIRD);
    slow.serve(&mut host, |_, _| ());
    assert_eq!(slow.news.last(), Some(&(1, EXITED)), "{ends_well}");
    stop(host)
}

/// `tgkill` straight behind `clone`, five times, to a thread that computes and makes no call. Its number is good from the moment when
/// `clone` has answered. The handler asks which thread it is on, and none of the signals has gone to whoever sent it.
#[test]
fn a_signal_finds_a_new_and_busy_thread() {
    const ALL_SENT: u64 = HANDLED + 8;
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.here();
    all.is_told(GETTID, 2);
    all.0.push(Step::Store(HANDLED, 1));
    all.0.push(Step::Call([RT_SIGRETURN, 0, 0]));
    let second = all.here();
    all.computes_until(HANDLED, 1);
    all.computes_until(ALL_SENT, 1);
    all.leaves();
    let begins = all.here();
    for word in [FAR, HANDLED, ALL_SENT] {
        all.0.push(Step::Store(word, 0));
    }
    all.catches(usr1, handler, 0, 0);
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    for _ in 0..5 {
        all.does([TGKILL, with_a_third(1, usr1.get().into()), 2]);
    }
    all.0.push(Step::Store(ALL_SENT, 1));
    // The kernel clears it as the thread leaves, and that may already have happened.
    all.computes_until(NUMBER.into(), 0);
    all.ends();
    alone("threads::a_signal_finds_a_new_and_busy_thread", || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[]);
        assert_eq!(end, EXITED, "the new thread took the signal, and no other");
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}
/// A thread sleeps in a `read` of the host's input, and a sibling sends it a signal with a handler. The read answers EINTR. What comes later
/// is for the next one.
#[test]
fn a_sibling_cuts_a_read_of_the_input_short() {
    let usr1 = Signal::SIGUSR1;
    let mut all = Family::new();
    let handler = all.handler_marks(HANDLED, 1);
    let second = all.here();
    all.moves(READ, [0, 100], OWN, Errno::EINTR.into());
    all.finds_at(HANDLED, 1);
    // It stays until the first thread sleeps, or that would find nobody to wait for.
    all.comes_to(SECOND);
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.0.push(Step::Store(HANDLED, 0));
    all.catches(usr1, handler, 0, 0);
    all.moves(READ, [0, 1], OWN, super::bytes(1));
    all.adds_on_stack(second, 2, NUMBER, (FAR as u32) + 0x800);
    all.comes_to(FIRST);
    all.does([TGKILL, with_a_third(1, usr1.get().into()), 2]);
    all.joins(2, NUMBER);
    all.comes_to(THIRD);
    all.moves(READ, [0, 100], OWN, super::bytes(4));
    all.ends();
    alone("threads::a_sibling_cuts_a_read_of_the_input_short", || {
        let (mut host, mut slow) = (linux_with(2), Slow::new(PAGE));
        host.hold(FIRST);
        host.hold(SECOND);
        host.hold(THIRD);
        launch_linux(&mut host, 1, [1, 0, 0], &program(&all.0, begins.0));
        let first = slow.keep_the_recv(&mut host);
        host.brings(first, b"1");
        let recv = slow.keep_the_recv(&mut host);
        host.let_go(FIRST);
        slow.serve(&mut host, |_, _| ());
        let at: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        assert_eq!(at, [SECOND], "the signal has cut the sibling's read short");
        host.let_go(SECOND);
        slow.serve(&mut host, |_, _| ());
        host.brings(recv, b"late");
        host.let_go(THIRD);
        slow.serve(&mut host, |_, _| ());
        let end = slow.news.last();
        assert_eq!(end, Some(&(1, EXITED)), "the next read has what came late");
        stop(host)
    })
}

/// A process sends itself SIGCONT, which first takes the stop signals back from each of its threads. It comes back from `kill`, whether it
/// has fewer threads than one hold looks at, as many or more. With exactly 64, which is one hold, it once never did.
fn cont_comes_back_with(name: &str, threads: u32) {
    let mut all = Family::new();
    let sleeper = all.here();
    all.asks([cuts::PAUSE, 0, 0], Errno::EINTR.into());
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    for n in 2..=threads {
        all.adds(sleeper, n, NUMBER);
    }
    all.does([KILL, 1, Signal::SIGCONT.get().into()]);
    all.ends();
    alone(name, || {
        let mut one = OneByOne::on(linux_with(2));
        let (end, gaps) = one.goes_through(&all, begins, &[]);
        assert_eq!((end, gaps), (EXITED, Gaps::NONE), "{threads} threads");
        stop(one.host)
    })
}
#[test]
fn sigcont_comes_back_with_63_threads() {
    cont_comes_back_with("threads::sigcont_comes_back_with_63_threads", 63)
}
#[test]
fn sigcont_comes_back_with_64_threads() {
    cont_comes_back_with("threads::sigcont_comes_back_with_64_threads", 64)
}
#[test]
fn sigcont_comes_back_with_65_threads() {
    cont_comes_back_with("threads::sigcont_comes_back_with_65_threads", 65)
}

/// A thread sleeps in a wait for a group, where one child is that lives. Another child has ended, and is moved there. There is one CPU, so
/// the thread does sleep by then: it has told the first one just before that, which goes on once nobody else runs.
///
/// Here it wakes and hears of the one that has come. On Linux it sleeps on, and hears of the other one: `moved_late`. docs/linux.md has the
/// reason, under "Different on purpose".
#[test]
fn a_child_that_has_ended_comes_into_a_group() {
    const STAYS: u32 = 2;
    const MOVED: u32 = 3;
    let mut all = Family::new();
    let stays = all.here();
    all.moves(READ, [3, 1], OWN, bytes(1));
    all.ends();
    let moved = all.here();
    all.ends();
    let second = all.here();
    all.moves(WRITE, [6, 1], OWN, bytes(1));
    all.asks(
        [WAIT4, STAYS.wrapping_neg().into(), 0],
        Pid::new(MOVED).into(),
    );
    all.moves(WRITE, [6, 1], OWN, bytes(1));
    all.leaves();
    let begins = all.here();
    all.0.push(Step::Store(FAR, 0));
    all.pipes(OWN, 0, [3, 4]);
    all.pipes(OWN, 0, [5, 6]);
    all.forks(stays, STAYS);
    all.forks(moved, MOVED);
    all.asks([SETPGID, STAYS.into(), STAYS.into()], ().into());
    all.asks(looks_at(MOVED), ().into());
    all.adds_on_stack(second, 4, NUMBER, (FAR as u32) + 0x800);
    all.moves(READ, [5, 1], OWN, bytes(1));
    all.asks([SETPGID, MOVED.into(), STAYS.into()], ().into());
    // The sleeper has it now, and not only once the other child has ended too.
    all.moves(READ, [5, 1], OWN, bytes(1));
    all.moves(WRITE, [4, 1], OWN, bytes(1));
    all.waits_for_a_good_one(STAYS);
    all.ends();
    alone("threads::a_child_that_has_ended_comes_into_a_group", || {
        let (mut host, mut slow) = (linux_then(1), Slow::new(PAGE));
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "whom the sleeper hears of"
        );
        stop(host)
    })
}

/// Row 6 of `SLICE4.md` section 5: 34 threads (33 workers + thread 1) hear of an end in portions
/// (`TOLD_AT_ONCE = 16`, crossing two portion edges). Using 33 workers rather than 999 avoids hitting
/// the debug-only `audit -> Members::forgotten()` single-hold walk limit (`STEPS_IN_ONE_HOLD`) when
/// `WhoLeavesTellsNobody` leaves untold workers behind; `forgotten()` is tracked as a follow-up.
/// Every worker sleeps on a private futex; thread 1 exits the whole process and every worker must go.
/// Also asserts more than one portion ran and no single hold told more than 16 threads,
/// and that one told as many.
#[test]
fn each_one_is_told() {
    const WORKERS: u32 = 33;
    const AT_MOST: usize = 16;
    let mut all = Family::new();
    let worker = all.here();
    all.does(futex(WORD, WAIT | PRIVATELY, 0));
    all.leaves();

    let begins = all.here();
    all.0.push(Step::Store(WORD.into(), 0));
    let last_spawned = WORD + 8;
    let spawn_loop = all.here();
    all.0.push(Step::Call([
        CLONE,
        with_a_third(A_THREAD | TELLS_PARENT, last_spawned),
        0,
    ]));
    all.0.push(Step::Call([GETTID, 0, 0]));
    all.0.push(Step::Until {
        back: all.here().0 - worker.0,
        n: 1,
    });
    all.0.push(Step::Load(last_spawned.into()));
    all.0.push(Step::Until {
        back: all.here().0 - spawn_loop.0,
        n: u64::from(1 + WORKERS),
    });
    all.ends();

    alone("threads::each_one_is_told", || {
        let host = boot_with(2, 64 << 20, |record, cpu| {
            run::<FakeCpu>(record, cpu, Kinds::link::<Linux<_>>)
        });
        let mut one = OneByOne::on(host);
        let (end, gaps) = one.goes_through(&all, begins, &[]);
        assert_eq!((end, gaps), (EXITED, Gaps::NONE));
        let holds = one.host.told_in_holds();
        assert!(
            holds.len() >= 2,
            "expected more than one portion hold: {holds:?}"
        );
        assert!(
            holds.iter().all(|&n| n <= AT_MOST),
            "a single hold told more than {AT_MOST} threads: {holds:?}"
        );
        // As in the kernel that ships, whatever cargo builds beside this one (#5442).
        assert_eq!(
            holds.iter().max(),
            Some(&AT_MOST),
            "so many hear in one hold: {holds:?}"
        );
        stop(one.host)
    })
}

/// Row 11 of `SLICE4.md` section 5: a leaving thread's user stack (holding its clear-tid word) is
/// unmapped and replaced with a new page holding a sentinel while the leaving thread is still
/// inside `clear_tid` right after waking the joiner (`Host::AFTER_CLEAR_TID`). After the leaving
/// thread finishes, the sentinel must still be intact.
#[test]
fn a_stack_goes_at_once() {
    const STACK: u32 = 0x3100_0000;
    const MUNMAP: u64 = 11;
    const SENTINEL: u64 = 0x1234_5678;
    let mut all = Family::new();

    let child = all.here();
    all.0.push(Step::Load(STACK.into()));
    all.comes_to(SECOND);
    all.leaves();

    let begins = all.here();
    let here = UserVa::new(STACK.into()).expect("a user address").into();
    let mmap_flags = with_a_fourth(PAGE as u32, PRIVATE | FIXED | ANONYMOUS);
    all.asks([MMAP, with_a_third(STACK, 3), mmap_flags], here);
    all.0.push(Step::Store(STACK.into(), 2));
    all.0.push(Step::Call([
        CLONE,
        with_a_third(A_THREAD | CLEARS, STACK),
        with_a_fourth(STACK, STACK),
    ]));
    all.0.push(Step::Call([GETTID, 0, 0]));
    all.0.push(Step::Until {
        back: all.here().0 - child.0,
        n: 1,
    });
    all.comes_to(FIRST);
    all.does(futex(STACK, WAIT, 2));
    all.asks([MUNMAP, STACK.into(), PAGE as u64], ().into());
    all.asks([MMAP, with_a_third(STACK, 3), mmap_flags], here);
    all.0.push(Step::Store(STACK.into(), SENTINEL));
    all.comes_to(THIRD);
    all.finds_at(STACK.into(), SENTINEL);
    all.ends();

    alone("threads::a_stack_goes_at_once", || {
        let mut one = OneByOne::on(linux_with(2));
        one.host.stop_the_clock();
        [FIRST, SECOND, THIRD]
            .into_iter()
            .for_each(|at| one.host.hold(at));
        one.ran += 1;
        let program = program(&all.0, begins.0);
        launch_linux(&mut one.host, one.ran, [0; 3], &program);
        one.slow.serve(&mut one.host, |_, _| ());
        let held = one.host.held();
        assert!(
            held.iter().any(|&(_, at)| at == SECOND),
            "thread 2 is held at SECOND: {held:x?}"
        );
        assert!(
            held.iter().any(|&(_, at)| at == FIRST),
            "thread 1 is held at FIRST: {held:x?}"
        );
        // Let thread 1 enter futex(STACK, WAIT, 2) and sleep.
        one.host.let_go(FIRST);
        one.slow.serve(&mut one.host, |_, _| ());
        // Hold Host::AFTER_CLEAR_TID so thread 2 stops inside clear_tid right after wake_one, while
        // thread 1 unmaps STACK, maps a new page with SENTINEL, and reaches THIRD.
        one.host.hold(Host::AFTER_CLEAR_TID);
        one.host.let_go(SECOND);
        one.slow.serve(&mut one.host, |_, _| ());
        let held = one.host.held();
        assert!(
            held.iter().any(|&(_, at)| at == THIRD),
            "thread 1 did not replace STACK and reach THIRD: {held:x?}"
        );
        assert!(
            held.iter().any(|&(_, at)| at == Host::AFTER_CLEAR_TID),
            "thread 2 was not still inside clear_tid after waking thread 1: {held:x?}"
        );
        one.host.let_go(Host::AFTER_CLEAR_TID);
        one.slow.serve(&mut one.host, |_, _| ());
        one.host.let_go(THIRD);
        one.slow.serve(&mut one.host, |_, _| ());
        let &(whose, news) = one.slow.news.last().expect("the launch");
        assert_eq!(
            (whose, news),
            (one.ran, EXITED),
            "the leaving thread overwrote the reused stack page"
        );
        stop(one.host)
    })
}

/// Every per-thread `prctl` setting (name, timerslack, keepcaps/securebits, MCE kill, no_new_privs,
/// pdeathsig) belongs to the calling thread, not the process (row N10).
#[test]
fn thread_own_settings_are_per_thread() {
    const SET_PDEATHSIG: u64 = 1;
    const GET_PDEATHSIG: u64 = 2;
    const GET_KEEPCAPS: u64 = 7;
    const SET_KEEPCAPS: u64 = 8;
    const SET_NAME: u64 = 15;
    const GET_NAME: u64 = 16;
    const GET_SECUREBITS: u64 = 27;
    const SET_TIMERSLACK: u64 = 29;
    const GET_TIMERSLACK: u64 = 30;
    const SET_NO_NEW_PRIVS: u64 = 38;
    const GET_NO_NEW_PRIVS: u64 = 39;
    const SET_MCE_KILL: u32 = 33;
    const GET_MCE_KILL: u64 = 34;
    const MCE_KILL_SET: u64 = 1;
    const MCE_EARLY: u32 = 1;
    const MCE_LATE: u32 = 0;

    use carrick_linux_abi::{BrokenMemory, KeepsRights, TimerSlack};
    let ans_slack = |n: u64| Answer::from(TimerSlack::from_any_arg(n));
    let ans_keep = |k: KeepsRights| Answer::from(k);
    let ans_bits = |k: KeepsRights| {
        let mut it = carrick_linux_abi::Itself::FIRST;
        it.keeps_rights = k;
        Answer::from(it.secure_bits())
    };
    let ans_mce = |b: BrokenMemory| Answer::from(b);
    let ans_nnp = |m: MoreRights| Answer::from(m);

    const NAME1: u32 = GIVES + 0x100;
    const NAME2: u32 = GIVES + 0x120;
    const GOT_NAME: u32 = GIVES + 0x140;
    const GOT_INT: u32 = GIVES + 0x160;
    const TID_B: u32 = NUMBER + 8;
    const TID_C: u32 = NUMBER + 16;

    let mut all = Family::new();

    // Grandchild thread spawned by sibling after setting PR_SET_NO_NEW_PRIVS.
    let grandchild = all.here();
    all.asks([PRCTL, GET_NO_NEW_PRIVS, 0], ans_nnp(MoreRights::Never));
    all.leaves();

    // Sibling thread: checks inherited values, changes each, verifies reset-to-0 timer slack.
    let sibling = all.here();
    // PR_GET_NAME inherits "1".
    all.0.push(Step::Store(GOT_NAME.into(), 0));
    all.asks([PRCTL, GET_NAME, GOT_NAME.into()], ().into());
    all.finds_at(GOT_NAME.into(), u64::from(b'1'));
    // PR_SET_NAME "2".
    all.asks([PRCTL, SET_NAME, NAME2.into()], ().into());
    all.asks([PRCTL, GET_NAME, GOT_NAME.into()], ().into());
    all.finds_at(GOT_NAME.into(), u64::from(b'2'));
    // PR_GET_TIMERSLACK inherits 60_001; set 60_002; reset 0 -> 60_001 (inherited default).
    all.asks([PRCTL, GET_TIMERSLACK, 0], ans_slack(60_001));
    all.asks([PRCTL, SET_TIMERSLACK, 60_002], ().into());
    all.asks([PRCTL, GET_TIMERSLACK, 0], ans_slack(60_002));
    all.asks([PRCTL, SET_TIMERSLACK, 0], ().into());
    all.asks([PRCTL, GET_TIMERSLACK, 0], ans_slack(60_001));
    all.asks([PRCTL, SET_TIMERSLACK, 60_002], ().into());
    // PR_GET_KEEPCAPS inherits 1 and SECBIT_KEEP_CAPS; clear to 0.
    all.asks([PRCTL, GET_KEEPCAPS, 0], ans_keep(KeepsRights::Yes));
    all.asks([PRCTL, GET_SECUREBITS, 0], ans_bits(KeepsRights::Yes));
    all.asks([PRCTL, SET_KEEPCAPS, 0], ().into());
    all.asks([PRCTL, GET_KEEPCAPS, 0], ans_keep(KeepsRights::No));
    all.asks([PRCTL, GET_SECUREBITS, 0], ans_bits(KeepsRights::No));
    // PR_MCE_KILL_GET inherits MCE_EARLY; change to MCE_LATE.
    all.asks([PRCTL, GET_MCE_KILL, 0], ans_mce(BrokenMemory::Early));
    all.asks(
        [PRCTL, with_a_third(SET_MCE_KILL, MCE_EARLY), MCE_KILL_SET],
        ().into(),
    );
    all.asks([PRCTL, GET_MCE_KILL, 0], ans_mce(BrokenMemory::Early));
    all.asks(
        [PRCTL, with_a_third(SET_MCE_KILL, MCE_LATE), MCE_KILL_SET],
        ().into(),
    );
    all.asks([PRCTL, GET_MCE_KILL, 0], ans_mce(BrokenMemory::Late));
    // PR_GET_PDEATHSIG starts at 0 (not inherited); set SIGUSR2.
    all.0.push(Step::Store(GOT_INT.into(), 99));
    all.asks([PRCTL, GET_PDEATHSIG, GOT_INT.into()], ().into());
    all.finds_at(GOT_INT.into(), 0);
    all.asks(
        [PRCTL, SET_PDEATHSIG, Signal::SIGUSR2.get().into()],
        ().into(),
    );
    all.asks([PRCTL, GET_PDEATHSIG, GOT_INT.into()], ().into());
    all.finds_at(GOT_INT.into(), Signal::SIGUSR2.get().into());
    // PR_SET_NO_NEW_PRIVS only affects this thread and threads it spawns.
    all.asks([PRCTL, GET_NO_NEW_PRIVS, 0], ans_nnp(MoreRights::Allowed));
    all.asks([PRCTL, SET_NO_NEW_PRIVS, 1], ().into());
    all.asks([PRCTL, GET_NO_NEW_PRIVS, 0], ans_nnp(MoreRights::Never));
    all.adds_on_stack(grandchild, 3, TID_C, (FAR as u32) + 0xc00);
    all.joins(3, TID_C);
    all.leaves();

    // Verify PR_SET_NO_NEW_PRIVS stayed 0 on the main thread when checking.
    let begins = all.here();
    all.0.push(Step::Store(NAME1.into(), u64::from(b'1')));
    all.0.push(Step::Store(NAME2.into(), u64::from(b'2')));
    all.asks([PRCTL, SET_NAME, NAME1.into()], ().into());
    all.asks([PRCTL, SET_TIMERSLACK, 60_001], ().into());
    all.asks([PRCTL, SET_KEEPCAPS, 1], ().into());
    all.asks(
        [PRCTL, with_a_third(SET_MCE_KILL, MCE_EARLY), MCE_KILL_SET],
        ().into(),
    );
    all.asks(
        [PRCTL, SET_PDEATHSIG, Signal::SIGUSR1.get().into()],
        ().into(),
    );
    all.adds_on_stack(sibling, 2, TID_B, (FAR as u32) + 0x800);
    all.joins(2, TID_B);
    // Main thread keeps every single one of its own settings unchanged.
    all.asks([PRCTL, GET_NAME, GOT_NAME.into()], ().into());
    all.finds_at(GOT_NAME.into(), u64::from(b'1'));
    all.asks([PRCTL, GET_TIMERSLACK, 0], ans_slack(60_001));
    all.asks([PRCTL, GET_KEEPCAPS, 0], ans_keep(KeepsRights::Yes));
    all.asks([PRCTL, GET_SECUREBITS, 0], ans_bits(KeepsRights::Yes));
    all.asks([PRCTL, GET_MCE_KILL, 0], ans_mce(BrokenMemory::Early));
    all.asks([PRCTL, GET_PDEATHSIG, GOT_INT.into()], ().into());
    all.finds_at(GOT_INT.into(), Signal::SIGUSR1.get().into());
    all.asks([PRCTL, GET_NO_NEW_PRIVS, 0], ans_nnp(MoreRights::Allowed));
    all.ends();

    alone("threads::thread_own_settings_are_per_thread", || {
        // One CPU: each new thread waits for the CPU until its maker sleeps in `joins`.
        let mut one = OneByOne::on(linux_with(1));
        // Nor does its slice end before that.
        one.host.stop_the_clock();
        let (end, gaps) = one.goes_through(&all, begins, &[]);
        assert_eq!(
            end, EXITED,
            "every per-thread prctl setting stayed per-thread"
        );
        assert_eq!(gaps, Gaps::NONE, "nothing here is unwritten");
        stop(one.host)
    })
}

/// `PR_SET_PDEATHSIG` fires when the *thread* that forked the child exits, even while the parent
/// process stays alive (`getppid()` stays the parent process). It must not fire for a sibling
/// thread's child, and `getppid()` stays unchanged until the parent process ends.
#[test]
fn pdeathsig_fires_when_creator_thread_ends() {
    const SET_PDEATHSIG: u64 = 1;
    const SIGUSR1: u64 = Signal::SIGUSR1.get() as u64;
    const USR1_BIT: u64 = 1u64 << (SIGUSR1 - 1);
    const HOLD_C1: u64 = FIRST;
    const HOLD_C2: u64 = SECOND;
    const HOLD_SIB_EXIT: u64 = THIRD;
    const HOLD_MAIN_JOINED: u64 = THIRD + 0x10;
    const CHILD1_ID: u32 = 2;
    const SIB_ID: u32 = 3;
    const CHILD2_ID: u32 = 4;

    let mut all = Family::new();

    // Child 1 (created by main thread): blocks SIGUSR1, sets PDEATHSIG, waits until sibling exits,
    // verifies no SIGUSR1 is pending and ppid is still 1.
    let child1 = all.here();
    all.puts(&[USR1_BIT]);
    all.does(hold_back(TAKES, 0));
    all.asks([PRCTL, SET_PDEATHSIG, SIGUSR1], ().into());
    all.comes_to(HOLD_C1);
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), 0);
    all.asks([GETPPID, 0, 0], Pid::FIRST.into());
    all.ends();

    // Child 2 (created by sibling thread): blocks SIGUSR1, sets PDEATHSIG, waits until sibling
    // exits, verifies SIGUSR1 IS pending and ppid is still 1.
    let child2 = all.here();
    all.puts(&[USR1_BIT]);
    all.does(hold_back(TAKES, 0));
    all.asks([PRCTL, SET_PDEATHSIG, SIGUSR1], ().into());
    all.comes_to(HOLD_C2);
    all.does([RT_SIGPENDING, GIVES.into(), SET.into()]);
    all.finds_at(GIVES.into(), USR1_BIT);
    all.asks([GETPPID, 0, 0], Pid::FIRST.into());
    all.ends();

    // Sibling thread: forks child 2, waits at HOLD_SIB_EXIT, then exits.
    let sibling = all.here();
    all.forks(child2, CHILD2_ID);
    all.comes_to(HOLD_SIB_EXIT);
    all.leaves();

    let begins = all.here();
    all.forks(child1, CHILD1_ID);
    all.adds_on_stack(sibling, SIB_ID, NUMBER, (FAR as u32) + 0x800);
    all.joins(SIB_ID, NUMBER);
    all.comes_to(HOLD_MAIN_JOINED);
    all.waits_for_a_good_one(CHILD1_ID);
    all.waits_for_a_good_one(CHILD2_ID);
    all.ends();

    alone("threads::pdeathsig_fires_when_creator_thread_ends", || {
        let mut host = linux_with(4);
        for place in [HOLD_C1, HOLD_C2, HOLD_SIB_EXIT, HOLD_MAIN_JOINED] {
            host.hold(place);
        }
        launch_linux(&mut host, 1, [0; 3], &program(&all.0, begins.0));
        let mut slow = Slow::new(PAGE);
        slow.serve(&mut host, |_, _| ());
        // All three are paused: child1 at HOLD_C1, child2 at HOLD_C2, sibling at HOLD_SIB_EXIT.
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        assert_eq!(held, [HOLD_C1, HOLD_C2, HOLD_SIB_EXIT]);
        // Let sibling exit while main thread still lives (waiting in join -> HOLD_MAIN_JOINED).
        host.let_go(HOLD_SIB_EXIT);
        slow.serve(&mut host, |_, _| ());
        let mut held: Vec<_> = host.held().into_iter().map(|(_, at)| at).collect();
        held.sort();
        assert_eq!(held, [HOLD_C1, HOLD_C2, HOLD_MAIN_JOINED]);
        // Release child1, child2, and main so both children check pending/ppid and main reaps them.
        host.let_go(HOLD_C1);
        host.let_go(HOLD_C2);
        host.let_go(HOLD_MAIN_JOINED);
        slow.serve(&mut host, |_, _| ());
        assert_eq!(
            slow.news.last(),
            Some(&(1, EXITED)),
            "child2 must hear SIGUSR1 on creator thread exit while child1 does not"
        );
        stop(host)
    })
}
