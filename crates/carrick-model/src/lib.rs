//! Runs a protocol under loom: in every order in which its threads can run, and with every value that a
//! relaxed load may return. `third_party/loom/WHAT_WE_CHANGED.md` says what that leaves out.
//!
//! Each scenario is a test of its own:
//! ```
//! # fn a_push_beside_the_last_look() {}
//! # fn the_counters_wrap() {}
//! carrick_model::scenarios! {
//!     finds_it_or_is_told = a_push_beside_the_last_look, None;
//!     wraps = the_counters_wrap, Some(3);
//! }
//! ```
//! One with too many orders has a limit beside it. Then it tries every order with at most that many
//! forced switches, and says so in its result. `MODEL_LIMIT` sets another one: a number, or `all`.
//!
//! What a scenario must notice is in its crate's `mistakes.rs`.
use std::{
    cell::{Cell, RefCell},
    env, panic,
    process::{self, Command},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

/// What the child reads: the limit that it must keep to.
const CHILD: &str = "MODEL_CHILD";

/// A test for each scenario: its name, a function that is one order of it, and its limit on forced
/// switches.
#[macro_export]
macro_rules! scenarios { ($($name:ident = $order:expr, $limit:expr;)*) => { $(
    #[test]
    fn $name() {
        $crate::holds(concat!(module_path!(), "::", stringify!($name)), $limit, $order)
    }
)* } }
/// The same for scenarios that must stop, and with which words. The first order that stops is the last.
#[macro_export]
macro_rules! stops { ($($name:ident = $order:expr, $why:expr;)*) => { $(
    #[test]
    fn $name() {
        $crate::stops(concat!(module_path!(), "::", stringify!($name)), $why, $order)
    }
)* } }

/// `test` is the whole path of the test that calls this. It runs once more, in a process of its own, and
/// explores its orders there.
///
/// # Panics
/// If `order` fails in any order, with the story of that one.
pub fn holds(test: &str, limit: Option<usize>, order: fn()) {
    let start = Instant::now();
    let limit = match env::var("MODEL_LIMIT").as_deref() {
        Ok("all") => None,
        Ok(k) => Some(k.parse().expect("MODEL_LIMIT is a number, or `all`")),
        Err(_) => limit,
    };
    let which = limit.map_or("every order".to_owned(), |k| {
        format!("up to {k} forced switches")
    });
    match explore(test, limit, order) {
        Ok(n) => println!("HOLDS {test}: {n} orders, {which}, {:.1?}", start.elapsed()),
        Err(why) => panic!("{test}: {why}"),
    }
}
/// As [`holds`], for what must stop with the words `why`.
///
/// # Panics
/// If no order stops, or the first that does says something else.
pub fn stops(test: &str, why: &str, order: fn()) {
    stops_within(test, None, why, order)
}
/// The same, with the scenario's limit on forced switches: does it come to this at all, among the orders that it tries?
///
/// # Panics
/// If no order stops, or the first that does says something else.
pub fn stops_within(test: &str, limit: Option<usize>, why: &str, order: fn()) {
    match explore(test, limit, order) {
        Ok(n) => panic!("{test}: it didn't stop in {n} orders"),
        Err(said) if said.starts_with(why) => println!("STOPS {test}: {why}"),
        Err(said) => panic!("{test}: {said}"),
    }
}

/// How many orders there were, or what went wrong in the first that failed.
fn explore(test: &str, limit: Option<usize>, order: fn()) -> Result<u64, String> {
    if let Ok(limit) = env::var(CHILD) {
        here(limit.parse().ok(), order)
    }
    let (_, path) = test
        .split_once("::")
        .expect("a path that begins with the crate");
    let limit = limit.map_or("all".to_owned(), |k| k.to_string());
    let out = Command::new(env::current_exe().expect("this program"))
        .args(["--exact", path, "--nocapture"])
        .env(CHILD, limit)
        .output()
        .expect("run it once more");
    let said = String::from_utf8_lossy(&out.stdout);
    match (
        out.status.success(),
        said.split_once("\nORDERS "),
        said.split_once("\nWHY "),
    ) {
        (true, Some((_, n)), _) => Ok(n.trim().parse().expect("how many orders")),
        (false, _, Some((_, why))) => Err(why.trim().to_owned()),
        _ => panic!(
            "{test}: the child broke\n{said}\n{}",
            String::from_utf8_lossy(&out.stderr)
        ),
    }
}
/// The child. It ends at the first failure, because loom can't unwind out of a deadlock.
fn here(limit: Option<usize>, order: fn()) -> ! {
    panic::set_hook(Box::new(|p| {
        let why = match p.payload_as_str().unwrap_or("?").split(';').next() {
            Some("deadlock") => "a thread sleeps for ever",
            why => why.unwrap_or("?"),
        };
        println!("\nWHY {}", why.replace('\n', " "));
        for (who, what) in story() {
            println!("  {who} {what}")
        }
        process::exit(9)
    }));
    let orders = Arc::new(AtomicU64::new(0));
    let count = orders.clone();
    let mut model = loom::model::Builder::new();
    model.preemption_bound = limit;
    model.max_branches = 10_000;
    EXPLORES.set(true);
    model.check(move || {
        count.fetch_add(1, Relaxed);
        STORY.with_borrow_mut(Vec::clear);
        order()
    });
    println!("\nORDERS {}", orders.load(Relaxed));
    process::exit(0)
}

thread_local! {
    /// Loom runs all its threads on one.
    static STORY: RefCell<Vec<(String, &'static str)>> = const { RefCell::new(Vec::new()) };
    static EXPLORES: Cell<bool> = const { Cell::new(false) };
}
/// Something that the running thread has done, for the story of this order. A test that isn't a model tells none.
pub fn note(what: &'static str) {
    if !EXPLORES.get() {
        return;
    }
    let who = format!("{:?}", loom::thread::current().id());
    STORY.with_borrow_mut(|story| story.push((who, what)))
}
/// What has happened in this order, and who did it.
pub fn story() -> Vec<(String, &'static str)> {
    STORY.with_borrow(Vec::clone)
}
/// Did the thread that asks do this? It then happened before whatever it does next.
pub fn did(what: &str) -> bool {
    let me = format!("{:?}", loom::thread::current().id());
    story().iter().any(|(who, did)| *who == me && *did == what)
}
