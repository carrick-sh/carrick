use carrick_wire::*; use std::sync::atomic::AtomicU32;
/// One order of events, by hand: the receiver looks for the last time between the sender's two steps.
fn a_push_beside_the_last_look() -> bool {
    let (tail, head) = (AtomicU32::new(0), AtomicU32::new(0)); let places = [AtomicU32::new(0), AtomicU32::new(0)];
    let ends = Ends { tail: &tail, head: &head, places: &places };
    ends.push(5) // nobody has looked yet, so the answer must be: ring
}
fn main() {
    #[cfg(carrick_planted)] for m in MISTAKES { println!("{} caught by {:?} only on {:?}", m.name, m.tests, m.only_on); }
    println!("planted now: {:#x}; push says ring: {}", planted(), a_push_beside_the_last_look());
}
