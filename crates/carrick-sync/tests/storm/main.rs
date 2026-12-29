//! The crate as it ships, on real threads, for as long as `STORM_SECS` says. Miri runs this too, to
//! look for undefined behaviour. `src/mistakes.rs` says what the storm must catch.
mod run;

fn weather<const SHIPS: bool>(seed: u64) {
    let secs = std::env::var("STORM_SECS").map_or(5, |s| s.parse().unwrap());
    let counts = run::storm::<SHIPS>(std::time::Duration::from_secs(secs), seed).unwrap();
    println!("as it ships: {SHIPS}, seed {seed}, {counts:?}");
    // Miri is too slow for the rare ones.
    if !cfg!(miri) {
        for (what, n) in counts {
            assert!(n > 0, "the storm never saw this: {what}")
        }
    }
}
#[test]
fn many_locks() {
    weather::<false>(1)
}
#[test]
fn the_locks_that_ship() {
    weather::<true>(2)
}
