//! The heap's pages, beside each other's (#4784). A page goes back to the frames once nobody has a piece of it, and at that
//! moment another CPU may want one.
use super::{
    machine::{beside, join_all, nothing_is_left, start},
    platform::{Loom, top, whole},
};
use crate::drain_here;
use carrick_mem::Bytes;

/// Two of these fill a page.
const HALF: usize = 2048;
/// So many pages of each size stay, and all others go.
const STAY: usize = 4;

carrick_model::scenarios! {
    a_page_empties_beside_a_take = || whole(two_halves), None;
}
fn half() -> Bytes<Loom<true>> {
    Bytes::new(&mut top(), &[7; HALF]).expect("there is memory")
}
/// Two CPUs have half a page each and give it back. So one of them empties the page, and it can't stay. The other one
/// takes a piece meanwhile.
fn two_halves() {
    start::<true>(|_, _| Ok(()));
    let full: Vec<_> = (0..2 * STAY).map(|_| half()).collect();
    let [mine, others] = [half(), half()];
    drop(full);
    drain_here::<Loom<true>>(&mut top().lend());
    beside::<true>(move || {
        drop(others);
        drain_here::<Loom<true>>(&mut top().lend());
        let again = half();
        assert!(
            again.iter().all(|byte| *byte == 7),
            "somebody else wrote there"
        );
        drop(again);
        drain_here::<Loom<true>>(&mut top().lend())
    });
    drop(mine);
    drain_here::<Loom<true>>(&mut top().lend());
    join_all::<true>();
    nothing_is_left::<true>()
}
