//! `stop`, `check` and `must` stop with the law's name and the caller's line.
use carrick_wire::{check, must, stop};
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

    let (stop_msg, stop_site) = catch(|| stop("stop-law"));
    let (check_msg, check_site) = catch(|| check(false, "check-law"));
    let (must_msg, must_site) = catch(|| {
        let _ = must::<u32>(None, "must-law");
    });

    let _ = panic::take_hook();
    if let Ok(prev) = Arc::try_unwrap(prev) {
        panic::set_hook(prev);
    }

    assert_eq!(stop_msg, "stop-law");
    assert_eq!(stop_site.as_ref().map(|(f, _)| f.as_str()), Some(file!()));
    assert_eq!(check_msg, "check-law");
    assert_eq!(check_site.as_ref().map(|(f, _)| f.as_str()), Some(file!()));
    assert_eq!(must_msg, "must-law");
    assert_eq!(must_site.as_ref().map(|(f, _)| f.as_str()), Some(file!()));
}
