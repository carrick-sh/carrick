//! Whose a place in memory is. A futex finds by that who waits for the same number: futex(2).
use super::*;
use carrick_mem::{SharedPlace, Whose};
use space_tests::ALL;

/// So many pages of `object`, from its page `first` on.
fn shows(cx: &mut Cx, space: &Space, to: VaRange, first: u64, object: &Ref<MemObject<OneEach>>) {
    let source = Source {
        object: object.clone(),
        first: PageNr(first),
        most: ALL,
    };
    let new = NewMapping {
        rights: Some(READ),
        mark: Mark::default(),
        what: Mapped::Shared(source),
    };
    map_at(cx, space, Some(to.start), to.pages.0, new).expect("room for a mapping");
}
/// So many bytes behind the start of a page.
fn whose(cx: &mut Cx, space: &Space, page: u64, bytes: u64, access: Access) -> Option<Whose> {
    let at = va(pages(page, 1).start.get() + bytes);
    space.whose(&mut cx.at, &cx.me, at, access)
}
fn shared(cx: &mut Cx, space: &Space, page: u64, bytes: u64) -> SharedPlace {
    match whose(cx, space, page, bytes, Access::Read) {
        Some(Whose::Shared(place)) => place,
        other => panic!("page {page} is everybody's, and not {other:?}"),
    }
}
/// Each has the object at an address of its own, and one of them has it twice. A page keeps its place when the mapping around it changes,
/// and nobody ever gets that place again.
#[test]
fn two_programs_mean_one_place() {
    alone("whose::two_programs_mean_one_place", || {
        once(16 << 20, |cx| {
            let object = MemObject::zeros(&mut cx.at, Pages(4)).expect("room");
            let [one, two] = [Active::own(cx), Active::own(cx)];
            shows(cx, &one, pages(0, 4), 0, &object);
            // Its pages 2 and 3, and one that it doesn't have.
            shows(cx, &two, pages(10, 3), 2, &object);
            shows(cx, &two, pages(20, 1), 2, &object);
            let place = shared(cx, &one, 2, 8);
            for page in [10, 20] {
                assert_eq!(
                    shared(cx, &two, page, 8),
                    place,
                    "the same page of the same object"
                )
            }
            assert_ne!(shared(cx, &one, 2, 12), place, "4 bytes further on");
            assert_ne!(shared(cx, &one, 3, 8), place, "the next page");
            assert_eq!(
                whose(cx, &two, 12, 8, Access::Read),
                None,
                "the object has no such page"
            );
            // What is left of the mapping begins at that page now.
            unmap(cx, &one, pages(0, 2)).expect("there is room");
            assert_eq!(shared(cx, &one, 2, 8), place, "behind a cut");
            // Nobody has it any more, and the next object may well lie where it was.
            drop((one, two, object));
            cx.drain();
            let object = MemObject::zeros(&mut cx.at, Pages(4)).expect("room");
            let one = Active::own(cx);
            shows(cx, &one, pages(0, 4), 0, &object);
            assert_ne!(shared(cx, &one, 2, 8), place, "another object's page");
            drop((one, object));
            cx.drain();
            nothing_is_out(cx, "all that")
        })
    })
}
/// Memory of its own has no other name than its address. And nothing is anybody's where the program may not do that.
/// No mistake: checks the plain answers of Space::whose for private and unmapped memory and Space::number.
#[test]
fn what_is_ones_own_is_nobody_elses() {
    alone("whose::what_is_ones_own_is_nobody_elses", || {
        once(16 << 20, |cx| {
            let space = Active::own(cx);
            map(cx, &space, Some(pages(0, 1).start), 1, READ).expect("room");
            for (page, access, want) in [
                (0, Access::Read, Some(Whose::Own)),
                (0, Access::Write, None),
                (1, Access::Read, None),
            ] {
                let is = whose(cx, &space, page, 4, access);
                assert_eq!(is, want, "page {page} for {access:?}")
            }
            let child = Active::own(cx);
            assert_eq!(space.number(), space.number(), "it's one space");
            assert_ne!(space.number(), child.number(), "these are two");
            drop((space, child));
            cx.drain();
            nothing_is_out(cx, "all that")
        })
    })
}
