//! How much memory a container uses, as one walk over all memories finds it (#4980).
use super::*;
use carrick_mem::{Ref, Tally, Walk};

/// Programs go on starting others while somebody adds up what the containers use. The walk goes to the oldest memory, so it meets none that was
/// made after it had begun, and ends however many come.
#[test]
fn a_walk_meets_nobody_who_comes_later() {
    alone("sums::a_walk_meets_nobody_who_comes_later", || {
        once(16 << 20, |cx| {
            let tally = |cx: &mut Cx| Tally::new(&mut cx.at).expect("there is memory");
            let begins = |cx: &mut Cx, by: &Ref<Tally<OneEach>>| {
                carrick_mem::Space::new_for(&mut cx.at, by).expect("there is memory")
            };
            let [early, late] = [(); 2].map(|()| tally(cx));
            let mut all: Vec<_> = (0..3).map(|_| begins(cx, &early)).collect();
            let mut walk = Walk::begins();
            let mut met = 0;
            while walk.goes_on(&mut cx.at.lend()) {
                met += 1;
                assert!(met <= 3, "it was made after the walk began");
                // One more each time that it has met one.
                all.push(begins(cx, &late))
            }
            // Each is its first page table.
            assert_eq!(walk.found(&early), Pages(3), "all that were there");
            assert_eq!(
                walk.found(&late),
                Pages(0),
                "it was made after the walk began"
            );
            drop(walk);
            let walk = Walk::over_all(&mut cx.at.lend());
            assert_eq!(walk.found(&late), Pages(3), "the next one meets them");
            drop((walk, all, early, late));
            cx.drain()
        })
    })
}
