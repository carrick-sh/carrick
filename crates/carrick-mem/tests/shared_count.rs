//! The count of a page that two spaces share, in every order and with every value that a relaxed load may return.
//!
//! Each space has a lock of its own, so parent and child don't exclude each other. All that is between them is the
//! count: whoever drops one releases, and whoever finds itself alone acquires. **This runs no code of `frames.rs`.**
//! `let_go` below does what `Frames::let_go` does today, and `is_shared` what F2 is to write.
use loom::{
    cell::UnsafeCell,
    sync::{
        Arc,
        atomic::{
            AtomicU32,
            Ordering::{self, Acquire, Relaxed, Release},
            fence,
        },
    },
    thread,
};

struct Shared {
    count: AtomicU32,
    page: UnsafeCell<u32>,
}
// SAFETY: `page` is only written by whoever has the last count. That is what this tests.
unsafe impl Sync for Shared {}

/// A space that has one count writes `mine` to the page. Returns what its page holds then, and whether it copied.
fn write(shared: &Shared, mine: u32, look: Ordering, let_go: Ordering) -> (u32, bool) {
    if shared.count.load(look) == 1 {
        // SAFETY: nobody else has it.
        let page = shared.page.with_mut(|page| unsafe {
            *page += mine;
            *page
        });
        return (page, false);
    }
    // SAFETY: nobody writes while two have it.
    let copy = shared.page.with(|page| unsafe { *page });
    if shared.count.fetch_sub(1, let_go) == 1 {
        fence(Acquire);
        // SAFETY: that was the last count. The allocator writes there next.
        shared.page.with_mut(|page| unsafe { *page = 0 })
    }
    (copy + mine, true)
}
fn both_write(look: Ordering, let_go: Ordering) {
    let shared = Arc::new(Shared {
        count: AtomicU32::new(2),
        page: UnsafeCell::new(100),
    });
    let child = {
        let shared = shared.clone();
        thread::spawn(move || write(&shared, 1, look, let_go))
    };
    let (parents, one) = write(&shared, 2, look, let_go);
    let (childs, two) = child.join().expect("it ends");
    assert_eq!(
        (parents, childs),
        (102, 101),
        "one sees what the other wrote"
    );
    assert!(one || two, "both write to one page");
}

carrick_model::scenarios! {
    parent_and_child_write_at_once = || both_write(Acquire, Release), None;
}
const RACE: &str = "Causality violation";
carrick_model::stops! {
    control_a_relaxed_look = || both_write(Relaxed, Release), RACE;
    control_a_relaxed_goodbye = || both_write(Acquire, Relaxed), RACE;
}
