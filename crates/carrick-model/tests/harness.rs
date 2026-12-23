//! A harness that says "holds" too easily is worse than none.
use loom::{
    sync::{Arc, Mutex},
    thread,
};
use std::panic::catch_unwind;

/// Each adds one to `n`, in two holds of its lock. So one of the two gets lost, but only if somebody is
/// interrupted between them.
fn two_that_count() {
    let n = Arc::new(Mutex::new(0));
    let add = |n: &Mutex<u32>| {
        let old = *n.lock().unwrap();
        carrick_model::note("has read");
        *n.lock().unwrap() = old + 1;
    };
    let other = {
        let n = n.clone();
        thread::spawn(move || add(&n))
    };
    add(&n);
    other.join().unwrap();
    assert_eq!(*n.lock().unwrap(), 2, "one was lost");
}
fn nobody_wakes_us() {
    thread::park()
}
/// What a scenario that should hold says, if it doesn't.
fn fails(test: &str, limit: Option<usize>, order: fn()) -> String {
    let test = format!("{}::{test}", module_path!());
    let said = catch_unwind(|| carrick_model::holds(&test, limit, order));
    *said.expect_err("it holds").downcast().expect("words")
}

#[test]
fn a_failure_tells_its_story() {
    let said = fails("a_failure_tells_its_story", None, two_that_count);
    assert!(said.contains("one was lost"), "{said}");
    assert_eq!(said.matches("has read").count(), 2, "{said}");
}
#[test]
fn a_deadlock_is_a_failure() {
    let said = fails("a_deadlock_is_a_failure", None, nobody_wakes_us);
    assert!(said.contains("a thread sleeps for ever"), "{said}");
}
/// Nobody may be interrupted, so nothing gets lost.
#[test]
fn a_limit_is_kept() {
    carrick_model::holds(
        concat!(module_path!(), "::a_limit_is_kept"),
        Some(0),
        two_that_count,
    )
}
/// The path is wrong, so its child runs no test at all.
#[test]
fn a_child_that_runs_nothing_is_a_failure() {
    let said = fails("there_is_no_such_test", None, two_that_count);
    assert!(said.contains("the child broke"), "{said}");
}
#[test]
fn what_never_stops_is_a_failure() {
    let test = concat!(module_path!(), "::what_never_stops_is_a_failure");
    let said = catch_unwind(|| carrick_model::stops(test, "a reason", || ()));
    let said: String = *said.expect_err("it passes").downcast().expect("words");
    assert!(said.contains("it didn't stop"), "{said}");
}
#[test]
fn whatever_stops_for_another_reason_is_a_failure() {
    let test = concat!(
        module_path!(),
        "::whatever_stops_for_another_reason_is_a_failure"
    );
    let said = catch_unwind(|| carrick_model::stops(test, "a reason", two_that_count));
    let said: String = *said.expect_err("it passes").downcast().expect("words");
    assert!(said.contains("one was lost"), "{said}");
}
