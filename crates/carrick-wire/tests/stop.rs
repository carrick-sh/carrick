//! `stop`, `check` and `must` stop with the law's name and the caller's line, with a reason and without one.
use carrick_wire::{
    check, must,
    reason::{self, Reason, because, law},
    stop,
};
use std::{
    cell::RefCell,
    panic::{self, AssertUnwindSafe, catch_unwind},
    sync::Arc,
};

#[test]
fn a_broken_law_stops_with_its_name() {
    thread_local! {
        static SITE: RefCell<Option<(String, u32)>> = const { RefCell::new(None) };
    }
    let prev = Arc::new(panic::take_hook());
    let prev_for_hook = Arc::clone(&prev);
    panic::set_hook(Box::new(move |info| {
        SITE.with(|s| {
            *s.borrow_mut() = info
                .location()
                .map(|loc| (loc.file().to_owned(), loc.line()));
        });
        prev_for_hook(info);
    }));
    let catch = |f: fn()| {
        SITE.with(|s| *s.borrow_mut() = None);
        let err = catch_unwind(AssertUnwindSafe(f)).expect_err("expected a stop");
        let msg = err
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| err.downcast_ref::<&str>().copied())
            .expect("stop payload must be text")
            .to_owned();
        let site = SITE.with(|s| s.borrow().clone());
        (msg, site)
    };

    check(true, "check-ok");
    assert_eq!(must(Some(7_u32), "must-ok"), 7);
    const LAW: Reason = law("a-law", "nobody hears this", "nor this");
    reason::check(true, LAW);
    assert_eq!(reason::must(Some(7_u32), LAW), 7);
    let not_there_line = line!() + 1;
    let not_there = || reason::must::<()>(None, because("must-reason", "nobody hears this"));

    // Each on one line, so that `line!()` is the caller's.
    let stopped = [
        (line!(), "stop-law", catch(|| stop("stop-law"))),
        (line!(), "check-law", catch(|| check(false, "check-law"))),
        (line!(), "must-law", catch(|| must::<()>(None, "must-law"))),
        (line!(), "a-law", catch(|| reason::stop(LAW))),
        (line!(), "a-law", catch(|| reason::check(false, LAW))),
        (not_there_line, "must-reason", catch(not_there)),
    ];

    let _ = panic::take_hook();
    if let Ok(prev) = Arc::try_unwrap(prev) {
        panic::set_hook(prev);
    }

    for (line, law, (said, site)) in stopped {
        assert_eq!(said, law);
        assert_eq!(site, Some((file!().to_owned(), line)), "{law}");
    }
}
