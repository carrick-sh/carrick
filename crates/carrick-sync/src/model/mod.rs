//! The real wait code under loom: the orders in which threads can run, and the values that a relaxed
//! load may return. Each scenario runs with a lock for each gate, and with one lock under them all.
//! `src/mistakes.rs` says which mistakes each must notice.
//!
//! A scenario with too many orders has a limit beside it: it tries every order with at most that many
//! forced switches. `MODEL_LIMIT` sets another one: a number, or `all`.
mod locks;
mod objects;
mod platform;
mod threads;

use crate::*;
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
    time::Instant,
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
    panic::set_hook(Box::new(|p| {
        let why = p.payload_as_str().unwrap_or("?").split(';').next().unwrap();
        let why = if why == "deadlock" {
            "a thread sleeps for ever"
        } else {
            why
        };
        println!("\nWHY {}", why.replace('\n', " "));
        for (who, what) in story::story() {
            println!("  {who} {what}")
        }
        process::exit(9)
    }));
    let f = scenario(v[0]).1[(v[1] == "one") as usize];
    let orders = Arc::new(AtomicU32::new(0));
    let count = orders.clone();
    let mut b = loom::model::Builder::new();
    b.preemption_bound = v[2].parse().ok();
    b.max_branches = 10_000;
    b.check(move || {
        count.fetch_add(1, SeqCst);
        story::tell();
        begin();
        f();
        finish()
    });
    println!("\nORDERS {}", orders.load(SeqCst));
}
/// How many orders were explored, or what went wrong.
fn explore(name: &str, one: bool, limit: Option<usize>) -> Result<String, String> {
    let locks = if one { "one" } else { "many" };
    let limit = limit.map_or("all".to_string(), |k| k.to_string());
    let out = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "model::child", "--nocapture"])
        .env("MODEL", format!("{name}:{locks}:{limit}"))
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
    match explore(name, one, limit) {
        Ok(n) => println!(
            "HOLDS {name}, {locks}: {n} orders, {which}, {:.1?}",
            start.elapsed()
        ),
        Err(e) => panic!("{name}, {locks}: {e}"),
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
        let said = explore(name, one, None).expect_err("it didn't stop");
        assert!(said.starts_with(why), "{name}: {said}");
        println!("STOPS {name}: {why}");
    }
}
