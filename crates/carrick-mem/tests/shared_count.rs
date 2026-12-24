//! The count of a page that two spaces share, in every order and with every value that a relaxed load may return.
//!
//! Each space has a lock of its own, so parent and child don't exclude each other. All that is between them is the
//! count: whoever drops one releases, and whoever finds itself alone acquires. **This runs no code of `frames.rs`.**
//! `write` below does what `Frames::let_go` and `Frames::is_shared` do. Since a fork shares whole lists of pages, there are two
//! counts, one behind the other: `Listed` has the steps of `list.rs`.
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

/// A page in a list that two spaces have. Each count is as in `frames.rs`: the list has one for each space, and the page one for
/// each list that names it.
struct Listed {
    list: AtomicU32,
    /// Does the list name the page? Only the last one that has it writes there.
    names_it: UnsafeCell<bool>,
    page: Shared,
    /// How often the page went back.
    back: AtomicU32,
}
// SAFETY: `names_it` is only written by whoever has the last count of the list. That is what this tests.
unsafe impl Sync for Listed {}
/// What one of them may do wrong.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    AsItIs,
    /// It counts the page for its own list only when it has let go of the old one.
    CountsTooLate,
    /// It looks whether it's the last one that has the list, and lets go after that.
    LooksIfItsTheLast,
    /// Its look at the list's count orders nothing.
    ARelaxedLook,
    /// It lets go of the list, and doesn't say what it did there.
    ARelaxedGoodbye,
    /// It looks at the page's count first, and at the list's after that.
    ThePageFirst,
}
impl Listed {
    fn page_goes(&self) {
        if self.page.count.fetch_sub(1, Release) == 1 {
            fence(Acquire);
            // SAFETY: that was the last count. The allocator writes there next.
            self.page.page.with_mut(|page| unsafe { *page = 0 });
            self.back.fetch_add(1, Relaxed);
        }
    }
    /// One space less has the list, as in `list.rs`.
    fn list_goes(&self, way: Way) {
        let empty = || {
            // SAFETY: nobody else has the list.
            self.names_it
                .with_mut(|names_it| unsafe { *names_it = false });
            self.page_goes()
        };
        if way == Way::LooksIfItsTheLast {
            if self.list.load(Acquire) == 1 {
                empty()
            }
            self.list.fetch_sub(1, Release);
            return;
        }
        let order = if way == Way::ARelaxedGoodbye {
            Relaxed
        } else {
            Release
        };
        if self.list.fetch_sub(1, order) == 1 {
            fence(Acquire);
            empty()
        }
    }
    /// A space writes `mine` to the page, and ends. Returns what its page held.
    fn write_and_end(&self, mine: u32, way: Way) -> u32 {
        let look = if way == Way::ARelaxedLook {
            Relaxed
        } else {
            Acquire
        };
        // Asked before the list. All others ask after that.
        let too_early = (way == Way::ThePageFirst).then(|| self.page.count.load(Acquire));
        let is_ours = self.list.load(look) == 1;
        if !is_ours {
            // A list of its own, which names the same page.
            // SAFETY: nobody writes while two have it.
            assert!(
                self.names_it.with(|names_it| unsafe { *names_it }),
                "the list was emptied"
            );
            if way == Way::CountsTooLate {
                self.list_goes(way);
                self.page.count.fetch_add(1, Relaxed);
            } else {
                self.page.count.fetch_add(1, Relaxed);
                self.list_goes(way)
            }
        }
        let count = || self.page.count.load(Acquire);
        if too_early.filter(|_| is_ours).unwrap_or_else(count) == 1 {
            // SAFETY: only our list names it, and nobody else has that.
            let was = self.page.page.with_mut(|page| unsafe {
                *page += mine;
                *page
            });
            if is_ours {
                self.list_goes(way)
            } else {
                self.page_goes()
            }
            return was;
        }
        // SAFETY: nobody writes while two have it.
        let copy = self.page.page.with(|page| unsafe { *page });
        // Its own list names the copy from now on. If that's the old one, it has nothing left to let go of.
        self.page_goes();
        if is_ours {
            // SAFETY: nobody else has it.
            self.names_it
                .with_mut(|names_it| unsafe { *names_it = false });
            self.list.fetch_sub(1, Release);
        }
        copy + mine
    }
}
fn both_write_through_one_list(way: Way) {
    let listed = Arc::new(Listed {
        list: AtomicU32::new(2),
        names_it: UnsafeCell::new(true),
        page: Shared {
            count: AtomicU32::new(1),
            page: UnsafeCell::new(100),
        },
        back: AtomicU32::new(0),
    });
    let child = {
        let listed = listed.clone();
        thread::spawn(move || listed.write_and_end(1, way))
    };
    let parents = listed.write_and_end(2, way);
    let childs = child.join().expect("it ends");
    assert_eq!(
        (parents, childs),
        (102, 101),
        "one sees what the other wrote"
    );
    assert_eq!(listed.back.load(Relaxed), 1, "how often the page went back");
}

carrick_model::scenarios! {
    parent_and_child_write_at_once = || both_write(Acquire, Release), None;
    parent_and_child_write_through_one_list = || both_write_through_one_list(Way::AsItIs), None;
}
const RACE: &str = "Causality violation";
carrick_model::stops! {
    control_a_relaxed_look = || both_write(Relaxed, Release), RACE;
    control_a_relaxed_goodbye = || both_write(Acquire, Relaxed), RACE;
    control_a_relaxed_look_at_a_list = || both_write_through_one_list(Way::ARelaxedLook), RACE;
    control_a_relaxed_goodbye_to_a_list = || both_write_through_one_list(Way::ARelaxedGoodbye), RACE;
    control_a_page_is_counted_too_late = || both_write_through_one_list(Way::CountsTooLate), "assertion `left == right` failed: one sees what the other wrote";
    control_the_page_is_asked_first = || both_write_through_one_list(Way::ThePageFirst), RACE;
    control_both_look_who_is_last = || both_write_through_one_list(Way::LooksIfItsTheLast), "assertion `left == right` failed: how often the page went back";
}
