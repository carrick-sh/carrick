//! A kernel thread stops where it has just opened a lock, and everybody else goes on until they rest.
//!
//! What is one step for a program may take several holds of a lock, and a mistake shows only if somebody comes in between. A test that
//! names such a place finds what its author has thought of. So this names none: a test asks for the places that a run has shown, and
//! [stops](Host::stops_between) at each of them once.
//!
//! **Nobody stands with a lock.** If the thread still has an outer one, that is no place. So nobody ever spins for one that stands.
//!
//! **The same places come each time.** Whenever the thread gets a CPU, it first waits until the others rest. Then it goes first: the
//! others wait where they open a lock, until it stands at its place or sleeps.
use super::{Host, Machine, here, machine, threads};
use carrick_arch::Arch;
use std::{
    cell::Cell,
    ffi::c_void,
    hash::{DefaultHasher, Hash, Hasher},
    ptr,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    time::Duration,
};

/// Which kernel thread, counted from 1 since the test has asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Made(pub u32);
/// Where a thread has just opened a lock and has none any more: which calls have led there, and for the n-th time. A bare count of locks
/// would move whenever a CPU has more or less to put away than the last time, and then a run could miss a place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// A hash of the return addresses. They are the same as long as this process lives.
    calls: u64,
    nth: u32,
}
/// This thread stops there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stop {
    pub who: Made,
    pub at: Place,
}
/// What came of it.
#[derive(Clone, Debug, Default)]
pub struct Between {
    /// The thread came to its place.
    pub was_there: bool,
    /// The places of each thread in their order. [`Made`] counts the threads.
    pub places: Vec<Vec<Place>>,
}

struct Plan {
    stop: Option<Stop>,
    /// Places are noted once this one is there.
    since: Made,
    /// It has come to a CPU, and hasn't waited for the others.
    has_come: bool,
    /// It has waited for them, is still on its CPU, and hasn't been at its place.
    goes_first: bool,
    /// Whose stack that is, or 0.
    made: Vec<u32>,
    said: Between,
}
static ON: AtomicBool = AtomicBool::new(false);
static PLAN: Mutex<Plan> = Mutex::new(Plan {
    stop: None,
    since: Made(0),
    has_come: false,
    goes_first: false,
    made: Vec::new(),
    said: Between {
        was_there: false,
        places: Vec::new(),
    },
});
std::thread_local! {
    /// How many locks it has.
    static LOCKS: Cell<u32> = const { Cell::new(0) };
    /// Where its stack was when its life began.
    static BASE: Cell<usize> = const { Cell::new(0) };
}

/// Where the thread stands, and where the others wait for it. No program has such an address.
const ITS_PLACE: u64 = u64::MAX;
const BEHIND_IT: u64 = u64::MAX - 1;
/// Where the thread waits for the others.
const COMES: u64 = u64::MAX - 2;
/// Far longer than the others need until they rest.
const LIMIT: Duration = Duration::from_secs(30);

impl Host {
    /// From now on kernel threads are counted, and one of them stops there. With `None` only their places are noted, once thread `since`
    /// has been made. As long as there is only one, nobody could come in between.
    pub fn stops_between(&mut self, stop: Option<Stop>, since: Made) {
        *plan() = Plan {
            stop,
            since,
            has_come: false,
            goes_first: false,
            made: vec![0; super::FakeCpu::STACKS],
            said: Between::default(),
        };
        ON.store(true, SeqCst)
    }
    /// Everybody rests, so whoever stands goes on. Says whether anybody did.
    pub fn goes_on(&mut self) -> bool {
        let held = self.held();
        let there = |place: &u64| held.iter().any(|(_, at)| at == place);
        let place = [ITS_PLACE, COMES, BEHIND_IT].into_iter().find(there);
        place.map(|at| self.let_go(at)).is_some()
    }
    /// Nobody is counted any more.
    pub fn was_between(&mut self) -> Between {
        ON.store(false, SeqCst);
        std::mem::take(&mut plan().said)
    }
}
fn plan() -> std::sync::MutexGuard<'static, Plan> {
    PLAN.lock().expect("a panic ends the process")
}
impl Plan {
    fn me(&self) -> Option<Made> {
        let n = self.made.get(threads::my_stack()?)?;
        (*n > 0).then_some(Made(*n))
    }
}
/// A stack gets a new thread.
pub(super) fn is_made(stack: usize) {
    if ON.load(SeqCst) {
        let mut plan = plan();
        plan.said.places.push(Vec::new());
        plan.made[stack] = plan.said.places.len() as u32
    }
}
/// The new thread begins on this host thread. It runs inside the last one's calls, and those aren't its own.
pub(super) fn begins() {
    let here = 0_u8;
    BASE.set(ptr::from_ref(&here).addr())
}
/// This thread has a CPU from now on, or is about to give it away.
pub(super) fn has_a_cpu(comes: bool) {
    if !ON.load(SeqCst) {
        return;
    }
    let mut plan = plan();
    let me = plan.me();
    if plan.said.was_there || me.is_none() || me != plan.stop.map(|stop| stop.who) {
        return;
    }
    plan.has_come = comes;
    plan.goes_first = false;
    drop(plan);
    if !comes {
        machine().lets_them_go()
    }
}
pub(super) fn takes_a_lock() {
    LOCKS.set(LOCKS.get() + 1)
}
pub(super) fn opens_a_lock() {
    let locks = LOCKS.get().checked_sub(1);
    LOCKS.set(locks.expect("whoever opens a lock has it"));
    if LOCKS.get() > 0 || !ON.load(SeqCst) {
        return;
    }
    let calls = calls();
    let mut plan = plan();
    let (me, mut now) = (plan.me(), None);
    if let Some(who) = me
        && plan.said.places.len() >= plan.since.0 as usize
    {
        let its = &mut plan.said.places[who.0 as usize - 1];
        let nth = its.iter().filter(|place| place.calls == calls).count() as u32;
        let at = Place { calls, nth };
        its.push(at);
        now = Some(Stop { who, at })
    }
    let Some(stop) = plan.stop.filter(|_| !plan.said.was_there) else {
        return;
    };
    if now == Some(stop) {
        plan.said.was_there = true;
        drop(plan);
        machine().lets_them_go();
        machine().stands_at(ITS_PLACE)
    } else if me == Some(stop.who) {
        // Also if its places don't count yet. Otherwise it would wait right after it has made somebody, until that one is through.
        if std::mem::take(&mut plan.has_come) {
            drop(plan);
            machine().stands_at(COMES);
            self::plan().goes_first = true
        }
    } else if plan.goes_first {
        drop(plan);
        machine().stands_at(BEHIND_IT)
    }
}
/// Who has called whom, from the thread's beginning down to here.
fn calls() -> u64 {
    struct Walk {
        hash: DefaultHasher,
        base: usize,
    }
    extern "C-unwind" fn each(at: *mut c_void, walk: *mut c_void) -> i32 {
        const GOES_ON: i32 = 0;
        const ENOUGH: i32 = 5;
        // SAFETY: `calls` lends it for the walk, and nobody else has it.
        let walk = unsafe { &mut *walk.cast::<Walk>() };
        // SAFETY: `at` is good for this call.
        let (frame, code) = unsafe { (_Unwind_GetCFA(at), _Unwind_GetIP(at)) };
        // The stack grows down. A CPU's own thread has no beginning.
        if walk.base != 0 && frame > walk.base {
            return ENOUGH;
        }
        code.hash(&mut walk.hash);
        GOES_ON
    }
    let mut walk = Walk {
        hash: DefaultHasher::new(),
        base: BASE.get(),
    };
    // SAFETY: `each` gets what it expects. Its answer says only whether it came to the end.
    unsafe { _Unwind_Backtrace(each, ptr::from_mut(&mut walk).cast()) };
    walk.hash.finish()
}
// What a panic of this program walks its stack with. It's there in every program with the standard library.
unsafe extern "C-unwind" {
    fn _Unwind_Backtrace(
        each: extern "C-unwind" fn(*mut c_void, *mut c_void) -> i32,
        with: *mut c_void,
    ) -> i32;
    fn _Unwind_GetIP(at: *mut c_void) -> usize;
    fn _Unwind_GetCFA(at: *mut c_void) -> usize;
}
impl Machine {
    fn stands_at(&self, at: u64) {
        let (one, me) = (self.cpu(here()), here().0 as usize);
        let mut power = self.power();
        // The first one may have come to its place since we looked, or sleep.
        if at == BEHIND_IT && !plan().is_first() {
            return;
        }
        power.held[me] = Some(at);
        self.over.notify_one();
        let held = |power: &mut super::Power| power.held[me].is_some();
        let waited = one.woken.wait_timeout_while(power, LIMIT, held);
        let (power, late) = waited.expect("a panic ends the process");
        drop(power);
        assert!(!late.timed_out(), "the others never rest")
    }
    /// Those who wait behind the first one.
    fn lets_them_go(&self) {
        let mut power = self.power();
        for (one, held) in self.cpus.iter().zip(&mut power.held) {
            if held.take_if(|held| *held == BEHIND_IT).is_some() {
                one.woken.notify_one()
            }
        }
    }
}
impl Plan {
    fn is_first(&self) -> bool {
        self.goes_first && !self.said.was_there
    }
}
