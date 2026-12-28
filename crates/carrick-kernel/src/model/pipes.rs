//! The page that a pipe keeps, beside a program that finds no memory. It runs Linux's own rule, `pipe/kept.rs`, compiled in here by its path.
use super::{
    machine::{beside, join_all, nothing_is_left, reach, runs, start_with, wait_for},
    platform::{Loom, World, top, whole},
    wrong,
};
use crate::drain_here;
use carrick_mem::{Counted, Sys};
use carrick_sync::{Mutex, SizeL, Until};
use kept::Kept;
use std::{iter, sync::Arc, vec::Vec};

#[path = "../../../carrick-guest-linux/src/pipe/kept.rs"]
mod kept;

scenarios! {
    a_kept_page_is_on_no_way = kept_beside_a_wait::<SHIPS>, None;
    a_second_page_goes_back = second_beside_a_wait::<SHIPS>, None;
}
type Page<const SHIPS: bool> = Counted<Loom<SHIPS>>;
/// A pipe as far as its pages go: those that have bytes, and the one that it keeps. All under its turn.
struct Pages<const SHIPS: bool> {
    kept: Kept<Loom<SHIPS>>,
    full: Vec<Page<SHIPS>>,
}
type Turn<const SHIPS: bool> = Mutex<Pages<SHIPS>, SizeL, Loom<SHIPS>>;

fn take<const SHIPS: bool>() -> Option<Page<SHIPS>> {
    Loom::<SHIPS>::memory().frames.take(&mut top()).ok()
}
/// Somebody has all frames, and so many of them are in the pipe. This CPU is the first.
fn no_memory_and<const SHIPS: bool>(
    full: usize,
) -> (&'static World<SHIPS>, Vec<Page<SHIPS>>, Arc<Turn<SHIPS>>) {
    start_with::<SHIPS>(64, |_, _| Ok(()));
    // SAFETY: nobody ever drops it: this count stays.
    let world = unsafe { &*Arc::into_raw(World::<SHIPS>::new()) };
    runs(world.me(0));
    let mut all: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    let full = all.split_off(all.len() - full);
    let kept = Kept::none();
    (world, all, Arc::new(Mutex::new(Pages { kept, full })))
}
/// A turn in which a reader finds each page of the pipe and leaves it empty.
fn reads_all<const SHIPS: bool>(pipe: &Turn<SHIPS>, world: &'static World<SHIPS>, cpu: usize) {
    let done = pipe.with(&mut top(), &world.me(cpu), Until::default(), |pages, _| {
        while let Some(page) = pages.full.pop() {
            pages.kept.keeps(page)
        }
    });
    done.expect("nobody kills it")
}
/// A turn in which a writer needs one page.
fn writes<const SHIPS: bool>(pipe: &Turn<SHIPS>, world: &'static World<SHIPS>, cpu: usize) -> bool {
    let done = pipe.with(&mut top(), &world.me(cpu), Until::default(), |pages, at| {
        let page = pages.kept.page(at).ok();
        let got = page.is_some();
        pages.full.extend(page);
        got
    });
    done.expect("nobody kills it")
}
/// All that the pipe has goes with it, and then there is so much memory.
fn goes<const SHIPS: bool>(pipe: Arc<Turn<SHIPS>>, all: Vec<Page<SHIPS>>, pages: usize) {
    drain_here::<Loom<SHIPS>>(&mut top().lend());
    join_all::<SHIPS>();
    let pipe = Arc::into_inner(pipe).expect("nobody else has the pipe");
    drop(pipe);
    let back: Vec<_> = iter::from_fn(take::<SHIPS>).collect();
    assert_eq!(back.len(), pages, "what a pipe leaves when it goes");
    drop((back, all));
    nothing_is_left::<SHIPS>()
}
/// One program reads the pipe empty and writes to it again, while another one wants memory. The writer gets the pipe's own page, and the
/// other one is refused. It doesn't wait for a page that nobody will give.
fn kept_beside_a_wait<const SHIPS: bool>() {
    let (world, all, pipe) = no_memory_and::<SHIPS>(1);
    let theirs = pipe.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        reads_all(&theirs, world, 1);
        assert!(
            writes(&theirs, world, 1),
            "no memory for a write, and the pipe had kept a page"
        )
    });
    let got = take::<SHIPS>();
    assert!(got.is_none(), "a pipe has kept a page, and somebody has it");
    goes(pipe, all, 1)
}
/// The pipe had two pages. It keeps one, and whoever hears that it has been read gets the other one.
fn second_beside_a_wait<const SHIPS: bool>() {
    let (world, all, pipe) = no_memory_and::<SHIPS>(2);
    let theirs = pipe.clone();
    beside::<SHIPS>(move || {
        runs(world.me(1));
        reads_all(&theirs, world, 1);
        reach::<SHIPS>(1)
    });
    wait_for::<SHIPS>(1);
    let got = take::<SHIPS>();
    assert!(got.is_some(), "no memory, and a pipe has given a page back");
    assert!(take::<SHIPS>().is_none(), "a pipe has kept no page");
    drop(got);
    goes(pipe, all, 2)
}
