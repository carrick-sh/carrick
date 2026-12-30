//! Which set holds which (`SLICE5.md`, 5.7), and who may change that at once. **It runs the kernel's own `shape.rs`.**
//!
//! A set of the model has the two lists that a lookout has, each with a lock of its own: whom it holds, and who holds it. A program has a file for
//! each, and so has a call that uses one. With its last file a set ends, and it goes out of all lists, one after the other.
use super::{
    machine::{beside, join_all, reach, runs, start_with, wait_for},
    platform::{Loom, World, top, whole},
};
use crate::shape::{LONGEST, Nests, Refused, STEPS, Shape, Way};
use carrick_sync::{At, Current, Drain, Law, Level, Locked, WatchL};
use std::{boxed::Box, cell::Cell, rc::Rc, sync::Arc, vec::Vec};

crate::scenarios! {
    two_close_a_ring = two_close_a_ring::<SHIPS>, Some(2);
    one_goes_as_two_come = one_goes_as_two_come::<SHIPS>, Some(2);
    two_make_a_row_too_long = two_make_a_row_too_long::<SHIPS>, Some(2);
    killed_in_line = killed_in_line::<SHIPS>, Some(2);
    killed_with_the_lock = killed_with_the_lock::<SHIPS>, Some(2);
    five_in_a_row = five_in_a_row::<SHIPS>, None;
    a_look_has_an_end = a_look_has_an_end::<SHIPS>, None;
}

type S<const SHIPS: bool> = Loom<SHIPS>;
struct List<const SHIPS: bool> {
    all: Vec<(u32, Set<SHIPS>)>,
    next: u32,
}
impl<const SHIPS: bool> Law for List<SHIPS> {
    fn settle<L: Level>(&mut self, _: &mut At<'_, L>) {}
}
struct Lists<const SHIPS: bool> {
    holds: Locked<List<SHIPS>, WatchL, S<SHIPS>>,
    is_in: Locked<List<SHIPS>, WatchL, S<SHIPS>>,
}
/// It has counts on others, and they on it. The end of a file cuts that.
#[derive(Clone)]
struct Set<const SHIPS: bool>(Arc<Lists<SHIPS>>);
impl<const SHIPS: bool> Set<SHIPS> {
    fn new() -> Self {
        let [holds, is_in] = [(); 2].map(|()| {
            Locked::new(List {
                all: Vec::new(),
                next: 0,
            })
        });
        Set(Arc::new(Lists { holds, is_in }))
    }
    fn list(&self, way: Way) -> &Locked<List<SHIPS>, WatchL, S<SHIPS>> {
        match way {
            Way::Down => &self.0.holds,
            Way::Up => &self.0.is_in,
        }
    }
    fn gets(&self, at: &mut At<'_, Drain>, way: Way, other: &Set<SHIPS>) {
        self.list(way).with(at, |list, _| {
            list.all.push((list.next, other.clone()));
            list.next += 1
        })
    }
    fn loses(&self, at: &mut At<'_, Drain>, way: Way, other: &Set<SHIPS>) {
        self.list(way)
            .with(at, |list, _| list.all.retain(|(_, one)| !one.is(other)))
    }
    /// All of its list, for whoever has the lock of the shape or is alone. **The way down says what is so.** Whoever takes one out cuts that first.
    /// So upwards some may show that hold this one no more, and they don't count.
    fn all(&self, at: &mut At<'_, Drain>, way: Way) -> Vec<Set<SHIPS>> {
        let mut all = Vec::new();
        let mut behind = None;
        while let Some((place, one)) = self.finds(at, way, behind) {
            if way == Way::Down || one.has(at, self) {
                all.push(one)
            }
            behind = Some(place)
        }
        all
    }
    fn has(&self, at: &mut At<'_, Drain>, other: &Set<SHIPS>) -> bool {
        let list = self.list(Way::Down);
        list.with(at, |list, _| list.all.iter().any(|(_, one)| one.is(other)))
    }
    fn finds(&self, at: &mut At<'_, Drain>, way: Way, behind: Option<u32>) -> Option<(u32, Self)> {
        self.list(way).with(at, |list, _| {
            let mut all = list.all.iter();
            all.find(|(place, _)| behind.is_none_or(|behind| *place > behind))
                .cloned()
        })
    }
    /// Bare: a count of sets, in the longest row that begins here. No row may have this one twice.
    fn row(&self, at: &mut At<'_, Drain>, way: Way, before: &[Set<SHIPS>]) -> usize {
        assert!(
            !before.iter().any(|one| one.is(self)),
            "a thing holds itself"
        );
        let mut before = before.to_vec();
        before.push(self.clone());
        let all = self.all(at, way).into_iter();
        1 + all.map(|one| one.row(at, way, &before)).max().unwrap_or(0)
    }
}
std::thread_local! {
    /// What the CPU does at its next look at a list, which holds the lock of the shape.
    static MEANWHILE: Cell<Option<fn()>> = const { Cell::new(None) };
}
impl<const SHIPS: bool> Nests for Set<SHIPS> {
    type Place = u32;
    fn next(&self, at: &mut At<'_, Drain>, way: Way, behind: Option<u32>) -> Option<(u32, Self)> {
        if let Some(meanwhile) = MEANWHILE.take() {
            meanwhile()
        }
        self.finds(at, way, behind)
    }
    fn is(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
/// An open file. A program has one, and so has whoever is in a call with it.
#[derive(Clone)]
struct File<const SHIPS: bool>(Arc<Open<SHIPS>>);
struct Open<const SHIPS: bool>(Set<SHIPS>);
impl<const SHIPS: bool> File<SHIPS> {
    fn new() -> Self {
        File(Arc::new(Open(Set::new())))
    }
    fn set(&self) -> &Set<SHIPS> {
        &self.0.0
    }
}
/// It ends as an open file does: first nobody holds it any more, and then it holds nobody.
impl<const SHIPS: bool> Drop for Open<SHIPS> {
    fn drop(&mut self) {
        let mut at = top();
        let at = &mut at.lend();
        for (way, back) in [(Way::Up, Way::Down), (Way::Down, Way::Up)] {
            while let Some((_, other)) = self.0.finds(at, way, None) {
                self.0.loses(at, way, &other);
                other.loses(at, back, &self.0)
            }
        }
    }
}
/// One lock for all, as a kernel has it, and the threads.
struct All<const SHIPS: bool> {
    shape: Shape<S<SHIPS>>,
    world: Arc<World<SHIPS>>,
}
/// What a program hears.
type Hears = Result<(), Refused>;
impl<const SHIPS: bool> All<SHIPS> {
    fn new() -> &'static Self {
        start_with::<SHIPS>(64, |_, _| Ok(()));
        let all = Box::leak(Box::new(All {
            shape: Shape::default(),
            world: World::new(),
        }));
        runs(all.world.me(0));
        all
    }
    fn me(&'static self, thread: usize) -> Current<'static, S<SHIPS>> {
        self.world.me(thread)
    }
    /// As a call does it, which has a count on both files.
    fn puts(&'static self, thread: usize, outer: File<SHIPS>, inner: File<SHIPS>) -> Hears {
        let (outer_one, inner_one) = (outer.set(), inner.set());
        let puts = |at: &mut At<'_, Drain>| {
            inner_one.gets(at, Way::Up, outer_one);
            outer_one.gets(at, Way::Down, inner_one);
            // Nobody else changes anything now, but that something goes.
            let long = outer_one.row(at, Way::Up, &[]) + inner_one.row(at, Way::Down, &[]);
            assert!(long <= LONGEST, "so many are in a row: {long}")
        };
        let at = &mut top();
        (self.shape).puts(
            &mut at.lend(),
            &self.me(thread),
            (outer_one, inner_one),
            puts,
        )
    }
    /// `EPOLL_CTL_DEL`. It asks nobody for the shape.
    fn takes_out(outer: &File<SHIPS>, inner: &File<SHIPS>) {
        let at = &mut top();
        outer.set().loses(&mut at.lend(), Way::Down, inner.set());
        inner.set().loses(&mut at.lend(), Way::Up, outer.set())
    }
    /// The same beside others.
    fn puts_beside(
        &'static self,
        thread: usize,
        outer: &File<SHIPS>,
        inner: &File<SHIPS>,
    ) -> Rc<Cell<Option<Hears>>> {
        let hears = Rc::new(Cell::new(None));
        let (its, outer, inner) = (hears.clone(), outer.clone(), inner.clone());
        beside::<SHIPS>(move || {
            runs(self.me(thread));
            its.set(Some(self.puts(thread, outer, inner)))
        });
        hears
    }
}
/// A row of so many, from the first to the last.
fn row<const SHIPS: bool>(all: &'static All<SHIPS>, many: usize) -> Vec<File<SHIPS>> {
    let row: Vec<_> = (0..many).map(|_| File::new()).collect();
    for two in row.windows(2) {
        let [outer, inner] = two else {
            unreachable!("windows of two")
        };
        all.puts(0, outer.clone(), inner.clone())
            .expect("nothing is in the way")
    }
    row
}
/// All files are closed. No set knows another one then.
fn over<const SHIPS: bool>(files: impl IntoIterator<Item = Vec<File<SHIPS>>>) {
    let files: Vec<_> = files.into_iter().flatten().collect();
    let sets: Vec<_> = files.iter().map(|file| file.set().clone()).collect();
    drop(files);
    for set in sets {
        assert_eq!(Arc::strong_count(&set.0), 1, "a set has stayed in a list")
    }
}

/// The second set holds the third one. One thread puts the second into the first, and another one the first into the third. That would be a ring.
/// Meanwhile a program closes the second one, and then there may be none.
fn two_close_a_ring<const SHIPS: bool>() {
    let all = All::<SHIPS>::new();
    let [first, second, third] = [(); 3].map(|()| File::new());
    all.puts(0, second.clone(), third.clone())
        .expect("nothing is in the way");
    let one = all.puts_beside(1, &first, &second);
    // So the call has the last file of it, or this has.
    beside::<SHIPS>(move || drop(second));
    let other = all.puts(0, third.clone(), first.clone());
    join_all::<SHIPS>();
    match (one.take().expect("it has heard"), other) {
        (Ok(()), Ok(()) | Err(Refused::ARing)) | (Err(Refused::ARing), Ok(())) => {}
        other => panic!("what the two hear: {other:?}"),
    }
    over([std::vec![first, third]])
}
/// The first set holds the second one, and that the third one. One thread takes the second out of the first. Another one puts a fourth into the
/// third, and one more the first into the fourth. If the first two sets are apart by then, all of that is right.
///
/// Between the two cuts of whoever takes one out, the ways up may go round in a ring. A look there ends all the same, and at most it refuses.
fn one_goes_as_two_come<const SHIPS: bool>() {
    let all = All::<SHIPS>::new();
    let files: Vec<_> = (0..4).map(|_| File::new()).collect();
    let [first, second, third, fourth] = &files[..] else {
        unreachable!("four")
    };
    for (outer, inner) in [(first, second), (second, third)] {
        all.puts(0, outer.clone(), inner.clone())
            .expect("nothing is in the way")
    }
    let one = all.puts_beside(1, third, fourth);
    let (outer, inner) = (first.clone(), second.clone());
    beside::<SHIPS>(move || All::takes_out(&outer, &inner));
    let other = all.puts(0, fourth.clone(), first.clone());
    join_all::<SHIPS>();
    match (one.take().expect("it has heard"), other) {
        (Ok(()), Ok(()) | Err(Refused::ARing | Refused::TooLong))
        | (Err(Refused::ARing | Refused::TooLong), Ok(())) => {}
        other => panic!("what the two hear: {other:?}"),
    }
    over([files])
}
/// Three rows of two. One thread puts the second behind the first, and another one the third behind the second. Each alone is right, and both would
/// make six.
fn two_make_a_row_too_long<const SHIPS: bool>() {
    let all = All::<SHIPS>::new();
    let files = [(); 3].map(|()| row(all, 2));
    let [a, b, c] = &files;
    let one = all.puts_beside(1, &a[1], &b[0]);
    let other = all.puts(0, b[1].clone(), c[0].clone());
    join_all::<SHIPS>();
    match (one.take().expect("it has heard"), other) {
        (Ok(()), Err(Refused::TooLong)) | (Err(Refused::TooLong), Ok(())) => {}
        other => panic!("what the two hear: {other:?}"),
    }
    over(files)
}
const HAS_THE_LOCK: u32 = 1;
const HAS_GONE: u32 = 2;
/// Somebody has the lock, and looks. Another one waits for it, and is killed. It goes at once, and not only when the lock opens. Then the
/// next one gets it.
fn killed_in_line<const SHIPS: bool>() {
    let all = All::<SHIPS>::new();
    let files: Vec<_> = (0..4).map(|_| File::new()).collect();
    let (outer, inner) = (files[2].clone(), files[3].clone());
    beside::<SHIPS>(move || {
        runs(all.me(1));
        wait_for::<SHIPS>(HAS_THE_LOCK);
        let heard = all.puts(1, outer, inner);
        assert!(matches!(heard, Err(Refused::Killed(_))), "{heard:?}");
        reach::<SHIPS>(HAS_GONE)
    });
    beside::<SHIPS>(move || {
        wait_for::<SHIPS>(HAS_THE_LOCK);
        all.world.word[1].kill(&mut top())
    });
    MEANWHILE.set(Some(|| {
        reach::<SHIPS>(HAS_THE_LOCK);
        wait_for::<SHIPS>(HAS_GONE)
    }));
    let heard = all.puts(0, files[0].clone(), files[1].clone());
    assert!(heard.is_ok(), "{heard:?}");
    let heard = all.puts(0, files[2].clone(), files[3].clone());
    assert!(heard.is_ok(), "{heard:?}");
    join_all::<SHIPS>();
    over([files])
}
/// Somebody is killed while it has the lock, or before, or behind that. Whoever comes next gets it.
fn killed_with_the_lock<const SHIPS: bool>() {
    let all = All::<SHIPS>::new();
    let files: Vec<_> = (0..3).map(|_| File::new()).collect();
    let one = all.puts_beside(1, &files[0], &files[1]);
    beside::<SHIPS>(move || all.world.word[1].kill(&mut top()));
    let heard = all.puts(0, files[1].clone(), files[2].clone());
    assert!(heard.is_ok(), "{heard:?}");
    join_all::<SHIPS>();
    let heard = one.take().expect("it has heard");
    assert!(
        matches!(heard, Ok(()) | Err(Refused::Killed(_))),
        "{heard:?}"
    );
    // Nobody has the lock any more.
    let set = File::new();
    let heard = all.puts(0, set.clone(), files[0].clone());
    assert!(heard.is_ok(), "{heard:?}");
    over([files, std::vec![set]])
}
/// Two rows are joined, however long each of them is. There are five together, or it's refused. And a row never goes back to where it begins.
fn five_in_a_row<const SHIPS: bool>() {
    let all = All::<SHIPS>::new();
    for upper in 1..=LONGEST {
        for lower in 1..=LONGEST {
            let (above, below) = (row(all, upper), row(all, lower));
            let last = above.last().expect("one at least").clone();
            let heard = all.puts(0, last.clone(), below[0].clone());
            if upper + lower > LONGEST {
                assert!(
                    matches!(heard, Err(Refused::TooLong)),
                    "a row that is too long: {upper} and {lower}, {heard:?}"
                )
            } else {
                assert!(heard.is_ok(), "{upper} and {lower}, {heard:?}")
            }
            let heard = all.puts(0, last.clone(), above[0].clone());
            assert!(matches!(heard, Err(Refused::ARing)), "{upper}: {heard:?}");
            drop(last);
            over([above, below])
        }
    }
}
/// A set that holds so many others, or is in so many.
fn wide<const SHIPS: bool>(
    all: &'static All<SHIPS>,
    way: Way,
    many: usize,
) -> (File<SHIPS>, Vec<File<SHIPS>>) {
    let one = File::new();
    let others: Vec<_> = (0..many).map(|_| File::new()).collect();
    for other in &others {
        let (outer, inner) = match way {
            Way::Down => (one.clone(), other.clone()),
            Way::Up => (other.clone(), one.clone()),
        };
        all.puts(0, outer, inner).expect("there are few steps yet")
    }
    (one, others)
}
/// A look has so many steps, both ways together: two for each set that it comes to, and one for the end of each way. What it comes to in two ways
/// counts twice.
fn a_look_has_an_end<const SHIPS: bool>() {
    /// With one that has nobody above it, or below.
    const MOST: usize = (STEPS - 2) / 2;
    let all = All::<SHIPS>::new();
    let puts = |outer: &File<SHIPS>, inner: &File<SHIPS>| all.puts(0, outer.clone(), inner.clone());
    for (many, what) in [(MOST, "enough"), (MOST + 1, "too many below")] {
        let ((one, mut rest), outer) = (wide(all, Way::Down, many), File::new());
        let heard = puts(&outer, &one);
        assert_eq!(
            matches!(heard, Err(Refused::TooMany)),
            many > MOST,
            "{what}: {heard:?}"
        );
        rest.extend([one, outer]);
        over([rest])
    }
    // Each way alone would do.
    for (above, is_refused) in [(MOST / 2, false), (MOST / 2 + 1, true)] {
        let (inner, mut rest) = wide(all, Way::Down, MOST - MOST / 2);
        let (outer, more) = wide(all, Way::Up, above);
        let heard = puts(&outer, &inner);
        assert_eq!(
            matches!(heard, Err(Refused::TooMany)),
            is_refused,
            "too many both ways: {heard:?}"
        );
        rest.extend(more);
        rest.extend([inner, outer]);
        over([rest])
    }
    // Two in the middle, and both hold the same three. So there are eight to come to, and not five.
    let (top_one, middle) = wide(all, Way::Down, 2);
    let last: Vec<_> = (0..3).map(|_| File::new()).collect();
    for one in &last {
        for two in &middle {
            puts(two, one).expect("there are few steps yet")
        }
    }
    let (outer, few) = wide(all, Way::Up, MOST - 8);
    let heard = puts(&outer, &top_one);
    assert!(heard.is_ok(), "just enough: {heard:?}");
    let (another, more) = wide(all, Way::Up, MOST - 7);
    let heard = puts(&another, &top_one);
    assert!(
        matches!(heard, Err(Refused::TooMany)),
        "what is reached twice counts twice: {heard:?}"
    );
    over([std::vec![top_one, outer, another], middle, last, few, more])
}
