//! The real wait code under loom: the orders in which threads can run, and the values that a relaxed
//! load may return. Each scenario runs with a lock for each gate, and with one lock under them all.
//! Then each planted mistake must fail in the scenarios named for it.
//!
//! A scenario with too many orders has a limit beside it: it tries every order with at most that many
//! forced switches. Its planted mistakes must fail within that limit. `MODEL_LIMIT` sets another one:
//! a number, or `all`.
mod locks;
mod objects;
mod platform;
mod threads;

use crate::{mistake::Mistake, *};
use platform::*;
use std::{
    boxed::Box,
    env, format, panic, println,
    process::{self, Command},
    string::{String, ToString},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering::SeqCst},
    },
    time::{Duration, Instant},
    vec::Vec,
};

/// Its name, with many locks and with one, and its limit on forced switches.
type Scenario = (&'static str, [fn(); 2], Option<usize>);
fn scenario(name: &str) -> Scenario {
    let stops = threads::STOPS.iter().chain(objects::STOPS).map(|(s, _)| s);
    let mut all = threads::ALL
        .iter()
        .chain(objects::ALL)
        .chain(locks::ALL)
        .chain(stops);
    *all.find(|s| s.0 == name)
        .unwrap_or_else(|| panic!("no scenario {name}"))
}
/// The words with which a scenario must stop the kernel, if it must.
fn last_words(name: &str) -> Option<&'static str> {
    let mut stops = threads::STOPS.iter().chain(objects::STOPS);
    stops.find(|(s, _)| s.0 == name).map(|(_, why)| *why)
}

/// Explores one scenario in this process. The first failure tells its story and exits, because loom
/// can't unwind out of a deadlock.
#[test]
#[ignore = "run by the others"]
fn child() {
    let Ok(what) = env::var("MODEL") else { return };
    let v: Vec<&str> = what.split(':').collect();
    let mistake = Mistake::ALL.iter().find(|m| format!("{m:?}") == v[2]);
    assert!(mistake.is_some() || v[2] == "-", "no mistake {}", v[2]);
    mistake::plant(mistake.copied());
    panic::set_hook(Box::new(|p| {
        let why = p.payload_as_str().unwrap_or("?").split(';').next().unwrap();
        let why = if why == "deadlock" {
            "a thread sleeps for ever"
        } else {
            why
        };
        println!("\nWHY {}", why.replace('\n', " "));
        for (who, what) in mistake::story() {
            println!("  {who} {what}")
        }
        process::exit(9)
    }));
    if v[0] == "storm" {
        let time = Duration::from_secs(1);
        let r = match v[1] {
            "one" => storm::storm::<true>(time, 1),
            _ => storm::storm::<false>(time, 1),
        };
        r.unwrap_or_else(|e| panic!("{e}"));
        return println!("\nORDERS 1");
    }
    let f = scenario(v[0]).1[(v[1] == "one") as usize];
    let orders = Arc::new(AtomicU32::new(0));
    let count = orders.clone();
    let mut b = loom::model::Builder::new();
    b.preemption_bound = v[3].parse().ok();
    b.max_branches = 10_000;
    b.check(move || {
        count.fetch_add(1, SeqCst);
        mistake::tell();
        begin();
        f();
        finish()
    });
    println!("\nORDERS {}", orders.load(SeqCst));
}
/// How many orders were explored, or what went wrong.
fn explore(name: &str, one: bool, mistake: &str, limit: Option<usize>) -> Result<String, String> {
    let locks = if one { "one" } else { "many" };
    let limit = limit.map_or("all".to_string(), |k| k.to_string());
    let out = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "model::child", "--nocapture"])
        .env("MODEL", format!("{name}:{locks}:{mistake}:{limit}"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    match (
        out.status.success(),
        text.split_once("ORDERS "),
        text.split_once("WHY "),
    ) {
        (true, Some((_, n)), _) => Ok(n.lines().next().unwrap().to_string()),
        (_, _, Some((_, why))) => Err(why.trim().to_string()),
        _ => panic!(
            "{name}: the child broke\n{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}

fn holds(name: &str, one: bool) {
    let start = Instant::now();
    let limit = match env::var("MODEL_LIMIT").as_deref() {
        Ok("all") => None,
        Ok(k) => Some(k.parse().expect("MODEL_LIMIT is a number, or `all`")),
        Err(_) => scenario(name).2,
    };
    let which = limit.map_or("every order".to_string(), |k| {
        format!("up to {k} forced switches")
    });
    let locks = if one { "one lock" } else { "many locks" };
    match explore(name, one, "-", limit) {
        Ok(n) => println!(
            "HOLDS {name}, {locks}: {n} orders, {which}, {:.1?}",
            start.elapsed()
        ),
        Err(e) => panic!("{name}, {locks}: {e}"),
    }
}
/// The fewest forced switches that show a mistake give the shortest story. A scenario has to show it
/// within its own limit.
fn caught(mistake: &str, one: bool, scenarios: &[&str]) {
    for name in scenarios {
        let wrong = |k| match (explore(name, one, mistake, Some(k)), last_words(name)) {
            (Err(e), Some(why)) if e.starts_with(why) => None,
            (Ok(_), Some(_)) => Some("the kernel didn't stop".to_string()),
            (r, _) => r.err(),
        };
        let limit = scenario(name).2.unwrap_or(4);
        let found = (0..=limit).find_map(|k| Some((k, wrong(k)?)));
        let Some((k, why)) = found else {
            panic!("SURVIVED: {mistake} in {name} with up to {limit} forced switches")
        };
        println!("CAUGHT {mistake} by {name} with {k} forced switches: {why}");
    }
}

/// A test with many locks and one with one lock, for each scenario.
macro_rules! scenarios { ($($name:ident = $f:ident($($arg:expr),*), $bound:expr;)*) => {
    pub const ALL: &[super::Scenario] = &[$((
        stringify!($name),
        [|| $f::<false>($($arg),*), || $f::<true>($($arg),*)],
        $bound,
    )),*];
    mod many { $(#[test] fn $name() { crate::model::holds(stringify!($name), false) })* }
    mod one { $(#[test] fn $name() { crate::model::holds(stringify!($name), true) })* }
} }
use scenarios;

/// Scenarios that must stop the kernel, and with which words.
macro_rules! stops { ($($name:ident = $f:ident($($arg:expr),*), $why:expr;)*) => {
    pub const STOPS: &[(super::Scenario, &str)] = &[$((
        (stringify!($name), [|| $f::<false>($($arg),*), || $f::<true>($($arg),*)], None),
        $why,
    )),*];
    mod stops { $(#[test] fn $name() { crate::model::stopped(stringify!($name)) })* }
} }
use stops;
fn stopped(name: &str) {
    let why = last_words(name).unwrap();
    for one in [false, true] {
        let said = explore(name, one, "-", None).expect_err("it didn't stop");
        assert!(said.starts_with(why), "{name}: {said}");
        println!("STOPS {name}: {why}");
    }
}

/// Each planted mistake, and the scenarios that must catch it. `one`: with one lock under them all.
macro_rules! planted { ($($name:ident $($one:ident)?: $($in_:ident),+;)*) => {
    #[expect(non_snake_case, reason = "each test has the name of its mistake")]
    mod planted { $(#[test] fn $name() {
        let _ = crate::mistake::Mistake::$name;
        crate::model::caught(stringify!($name), planted!(@ $($one)?), &[$(stringify!($in_)),+])
    })* }
    const PLANTED: &[Mistake] = &[$(Mistake::$name),*];
}; (@) => { false }; (@ one) => { true } }

planted! {
    TakeBeforeClaim: timeout, kill, futex_deadline;
    GrantOutsideLock: wake_one;
    TimeoutAlwaysWins: timeout;
    RequeueMovesClaimed: requeue_timed_out;
    ArmChecksFirst: kill;
    PostIgnoresArming: kill, signal;
    ParkRelaxed: wake_one, timeout, kill;
    ClaimRelaxed: wake_one;
    PostRelaxed: kill, signal;
    PostWithoutRelease: alert_carries;
    AttentionRelaxed: attention_alone_carries;
    ArmRefusesRelaxed: refused_alert_carries, refused_any_alert_carries;
    AliveRelaxed: kill_seen_by_alive_carries;
    DisarmRelaxed: alert_that_wakes_carries;
    AttentionBeforeKill: kill_comes_first;
    LifoQueue: served_in_order;
    FifoSkipsFirst: first_in_line_is_served_first;
    TryBriefIgnoresQueue: readers_behind_a_writer;
    ClockGoesBack: clock_never_goes_back;
    OnlyTheFirstTimeTells: clock_says_that_there_is_an_earlier_time;
    ParkStores: wake_one, timeout, kill;
    CheckThenEnrol: wake_one, futex;
    TimerClaimsLate: next_wait;
    LeavesThisCpusClock: clock_of_another_cpu;
    LeaveWithoutLaw: fifo_quits;
    TryNowWithoutLaw: take_lets_somebody_go_try_now;
    JoinWithoutLaw: take_lets_somebody_go_any;
    PromptTakesKill: prompt;
    StaleHome: requeue_deadline;
    AnyStays: any;
    AnyRefusedBlind: any_ready_and_signalled;
    OnePass: two_passes, object_lets_an_earlier_waiter_go;
    Barge: fifo_quits, readers_behind_a_writer;
    NextReadLate: wake_all, objects_in_a_row;
    NoNudge: user_mode;
    NudgeWithoutFence: user_mode_on_its_first_turn;
    MovesWithoutFence: user_mode_on_another_cpu, user_mode_on_its_first_turn;
    QueueCarriesNothing: kill, alert_carries, wake_all;
    WokenNeverQueued: threads_queue_after_the_outer_lock;
    TickLooksAtOne: clock_says_what_is_next;
    TimerMiddleToBack: timers_in_any_order;
    EqualTimerGoesFirst: equal_timers_in_the_order_they_came;
    LooksThenClears: signal;

    UnlockRelaxed: spinlock;
    LocksOneGateTwice: requeue_same_gate;
    LocksPairInCallOrder: requeues_cross, requeues_cross_reversed;
    LocksTheOneLockTwice one: threads_queue_after_the_outer_lock, object_granted_once;

    SettleSkipsAnObject: object_granted_once;
    ObjectLinkedTwice: object_withdrawn_from_another_cpus_list, object_on_three_cpus;
    ObjectRunsTwice: object_withdrawn_while_granted;
    ResultDropped: object_withdrawn_while_granted;
    NodeTakesNoCount: object_kept_alive_while_enrolled;
    WithdrawFreesALinkedNode: object_withdrawn_and_dropped;
    CountNeverGivenBack: object_granted_once;
    ErrandTakesTheNewCount: object_withdrawn_from_another_cpus_list;
    AnErrandFollowsItsGate: gate_dropped_after_the_grant;
    ACheckFollowsItsGate: gate_moved_with_a_node_in_it;
    SkipsHomeCheck: gate_moved_with_a_node_in_it, gate_moved_and_then_withdrawn_from;
    SkipsQueueCheck: gate_replaced_with_a_node_in_it, gate_replaced_and_checked;
    ObjectNobodyChecks: object_enrols_as_it_becomes_ready;
    ObjectChecksThenEnrols: object_enrols_as_it_becomes_ready;
    ClearsAfterGranted: object_enrols_again_from_granted;
    DrainsOnce: object_before_idle;
    TrustsALateCall: object_timer_set_again_as_it_fires;
}
/// One for each way in which the storm can fail: a check inside this crate, the count of the tokens,
/// and the count of the objects.
#[test]
fn the_storm_can_fail() {
    for (mistake, why) in [
        ("ParkStores", "I"),
        ("ResultDropped", "I4: tokens"),
        ("CountNeverGivenBack", "O2: readers"),
    ] {
        let said = explore("storm", false, mistake, None).expect_err("it didn't fail");
        assert!(said.starts_with(why), "{mistake}: {said}");
        println!("CAUGHT {mistake} by the storm: {said}");
    }
}
#[test]
fn every_mistake_is_looked_for() {
    for m in Mistake::ALL {
        assert!(PLANTED.contains(m), "nothing looks for {m:?}")
    }
}
