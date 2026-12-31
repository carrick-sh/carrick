//! Which memory ends when there is no frame left: `Memory::who_ends`.
use super::*;
use carrick_mem::{Held, Owners, Picked, Staying, Tally, Walk};
use std::ptr;
use std::sync::atomic::AtomicBool;

type Whose = Ref<Tally<Fake>>;
/// A new memory with so many pages, for a program of this container.
fn one_with(cx: &mut Cx, by: &Whose, n: usize) -> Ref<Space> {
    let space = half_made(cx, by, n);
    space.is_for_one_more(&mut cx.at);
    space
}
/// The same, and no program has it yet.
fn half_made(cx: &mut Cx, by: &Whose, n: usize) -> Ref<Space> {
    let space = Space::new_for(&mut cx.at, by).expect("there is memory");
    Active::with(cx, &space, |cx, space| {
        map(cx, space, Some(va(SOMEWHERE)), n, WRITE).expect("room");
        for page in 0..n as u64 {
            let at = SOMEWHERE + page * PAGE as u64;
            space_tests::put(cx, space, at, &mut [1]).expect("it may be written")
        }
    });
    space
}
fn container(cx: &mut Cx) -> Whose {
    Tally::new(&mut cx.at).expect("there is memory")
}
/// Its only program ends.
fn goes(cx: &mut Cx, space: Ref<Space>) {
    space.owners().has_to_go(&mut cx.at);
    has_gone(cx, space)
}
/// The same for one that somebody has killed before.
fn has_gone(cx: &mut Cx, space: Ref<Space>) {
    let owners = space.owners().clone();
    space.lets_go(&mut cx.at);
    drop(space);
    // Until then the space still has to close.
    cx.drain();
    owners.closes(&mut cx.at)
}
fn is(chosen: Option<Ref<Owners<Fake>>>, wanted: Option<&Ref<Space>>, why: &str) {
    let [chosen, wanted] = [chosen.as_ref(), wanted.map(|space| space.owners())]
        .map(|one| one.map(|one| &raw const **one));
    assert_eq!(chosen, wanted, "{why}")
}

/// First the container that uses the most, and then its largest memory. A container with one large program stays, if three
/// middle-sized ones beside it use more together.
#[test]
fn the_largest_of_the_largest_container_ends() {
    alone("most::the_largest_of_the_largest_container_ends", || {
        once(16 << 20, |cx| {
            let who = |cx: &mut Cx| memory().who_ends(&mut cx.at.lend());
            is(who(cx), None, "nobody has a memory");
            let [one, three] = [0; 2].map(|_| container(cx));
            let large = one_with(cx, &one, 100);
            is(who(cx), Some(&large), "the only one");
            let middle = [30, 60, 50].map(|n| one_with(cx, &three, n));
            is(who(cx), Some(&middle[1]), "three use more than one");

            // What a container holds beside its memories counts too.
            let mut held = Held::nothing(one.clone());
            held.more(Pages(200));
            is(who(cx), Some(&large), "it holds much beside its memory");
            drop(held);
            is(who(cx), Some(&middle[1]), "it holds no more");
            let [first, second, third] = middle;
            goes(cx, second);
            is(who(cx), Some(&large), "two are left, and use less");
            for space in [large, first, third] {
                goes(cx, space)
            }
            is(who(cx), None, "all have gone")
        })
    })
}
/// A memory that two programs share is one of its container's, and not two.
#[test]
fn a_shared_memory_is_one() {
    alone("most::a_shared_memory_is_one", || {
        once(16 << 20, |cx| {
            let who = |cx: &mut Cx| memory().who_ends(&mut cx.at.lend());
            let [pair, one] = [0; 2].map(|_| container(cx));
            let shared = one_with(cx, &pair, 60);
            shared.is_for_one_more(&mut cx.at);
            let large = one_with(cx, &one, 100);
            is(who(cx), Some(&large), "100 pages are more than 60");
            goes(cx, large);
            is(who(cx), Some(&shared), "the other one is left");
            let owners = shared.owners().clone();
            owners.has_to_go(&mut cx.at);
            shared.lets_go(&mut cx.at);
            owners.closes(&mut cx.at);
            goes(cx, shared)
        })
    })
}
/// The last program of a container has gone, and somebody in another one still has its shared memory mapped. So it uses the most, and nobody
/// there could end. The other container's program does.
#[test]
fn a_container_without_programs_is_passed_over() {
    alone("most::a_container_without_programs_is_passed_over", || {
        once(16 << 20, |cx| {
            let who = |cx: &mut Cx| memory().who_ends(&mut cx.at.lend());
            let [made_it, has_it] = [0; 2].map(|_| container(cx));
            let first = one_with(cx, &made_it, 1);
            let object = MemObject::zeros(&mut cx.at, Pages(200), Some(&made_it)).expect("room");
            let other = one_with(cx, &has_it, 1);
            Active::with(cx, &other, |cx, space| {
                object_tests::show(cx, space, pages(0, 200), WRITE, object);
                for page in 0..200 {
                    write(cx, space, pages(page, 1).start, 1).expect("it may be written");
                }
            });
            is(who(cx), Some(&first), "it uses the most, and has a program");
            goes(cx, first);
            // Somebody still makes a memory for it, so the picker meets this container first.
            let begun = half_made(cx, &made_it, 1);
            let walk = Walk::over_all(&mut cx.at.lend());
            let [all, its] = [&made_it, &has_it].map(|by| walk.found(by));
            assert!(all.0 > its.0 + 100, "the memory is still where it was made");
            drop(walk);
            is(who(cx), Some(&other), "the other container has a program");
            goes(cx, other);
            assert_eq!(made_it.held(), Pages(0), "its last mapping has gone");
            is(who(cx), None, "all have gone");
            drop(begun);
            cx.drain()
        })
    })
}
/// A fork or an `execve` makes a memory for a program that isn't there yet. If that ended, nobody would hear of it, and its maker may be
/// the first in line.
#[test]
fn a_memory_that_is_half_made_stays() {
    alone("most::a_memory_that_is_half_made_stays", || {
        once(16 << 20, |cx| {
            let who = |cx: &mut Cx| memory().who_ends(&mut cx.at.lend());
            let by = container(cx);
            let new = half_made(cx, &by, 200);
            is(who(cx), None, "it's nobody's yet");
            let small = one_with(cx, &by, 5);
            is(who(cx), Some(&small), "the other one is a program's");
            new.is_for_one_more(&mut cx.at);
            is(who(cx), Some(&new), "now both are");
            goes(cx, new);
            goes(cx, small)
        })
    })
}
/// All programs of a memory have to go already. It ends before any larger one, so that nobody ends who would go on. It does so too when
/// its space has gone and a program hasn't closed yet.
#[test]
fn whoever_goes_anyway_comes_first() {
    alone("most::whoever_goes_anyway_comes_first", || {
        once(16 << 20, |cx| {
            let who = |cx: &mut Cx| memory().who_ends(&mut cx.at.lend());
            let by = container(cx);
            let small = one_with(cx, &by, 5);
            small.is_for_one_more(&mut cx.at);
            let large = one_with(cx, &by, 100);
            small.owners().has_to_go(&mut cx.at);
            is(who(cx), Some(&large), "one of the two goes on");
            small.owners().has_to_go(&mut cx.at);
            is(who(cx), Some(&small), "both have to go");
            let owners = small.owners().clone();
            small.lets_go(&mut cx.at);
            small.lets_go(&mut cx.at);
            drop(small);
            cx.drain();
            owners.closes(&mut cx.at);
            let chosen = who(cx).expect("one of the two hasn't closed");
            assert!(
                ptr::eq(&raw const *chosen, &raw const *owners),
                "it goes anyway"
            );
            drop(chosen);
            owners.closes(&mut cx.at);
            is(who(cx), Some(&large), "it has gone");
            goes(cx, large)
        })
    })
}
/// A thread has been killed, and still has a last word for its memory. It stands in line for a page, and doesn't look for pages that nobody
/// has used. Another program has some. So the picker has them given back, and no memory ends for that page.
#[test]
fn unused_pages_go_before_a_memory_ends() {
    static HAS_ITS_PAGE: AtomicBool = AtomicBool::new(false);
    const ITS: u64 = 64;
    alone("most::unused_pages_go_before_a_memory_ends", || {
        on(2, SMALL, 0, |cx| {
            let space = if cx.cpu.0 == 0 {
                Some(begun(cx, 9))
            } else {
                None
            };
            cx.meet();
            let frames = &memory().frames;
            if cx.cpu.0 == 0 {
                cx.meet();
                let all = all_frames(cx);
                frames.somebody_picks(&mut cx.at);
                cx.meet();
                let turn = frames.waits_until_dry(&mut cx.at, &cx.me);
                assert!(
                    HAS_ITS_PAGE.load(Relaxed),
                    "a memory would end, and pages were there that nobody had used"
                );
                let picked = frames.marks(&mut cx.at, &cx.me, turn, None);
                assert!(matches!(picked, Picked::NobodyIsLeft), "it says so");
                cx.meet();
                drop((space, all))
            } else {
                let its = Active::own(cx);
                // A program's: whoever fills one that nobody has yet can do without a page.
                its.is_for_one_more(&mut cx.at);
                map(cx, &its, Some(pages(0, 1).start), ITS as usize, WRITE).expect("room");
                write(cx, &its, pages(ITS - 1, 1).start, 1).expect("the last one is alone");
                cx.meet();
                cx.meet();
                cx.me.word().kill(&mut cx.at);
                // From the last one down, so that none comes along here.
                let mut wants = (0..ITS - 1).rev().map(|page| {
                    // SAFETY: it stands for a thread that leaves.
                    let staying = unsafe { Staying::new() };
                    let at = pages(page, 1).start;
                    its.resolve_staying(&mut cx.at, &cx.me, staying, at, Access::Write)
                });
                assert!(
                    matches!(wants.next(), Some(Ok(()))),
                    "a page for its last word"
                );
                HAS_ITS_PAGE.store(true, Relaxed);
                let refused = wants.find(|done| done.is_err());
                assert!(refused.is_some(), "there is no memory in the end");
                drop(wants);
                cx.meet();
                let owners = its.owners().clone();
                owners.has_to_go(&mut cx.at);
                its.lets_go(&mut cx.at);
                drop(its);
                cx.drain();
                owners.closes(&mut cx.at)
            }
            cx.drain();
            cx.meet()
        })
    })
}
