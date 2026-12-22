//! The crate as it ships, on real threads, for as long as `STORM_SECS` says. Miri runs this too, to
//! look for undefined behaviour. What the storm must catch is in `src/model/mod.rs`.
mod run;

fn weather<const ONE: bool>(seed: u64) {
    let secs = std::env::var("STORM_SECS").map_or(5, |s| s.parse().unwrap());
    let counts = run::storm::<ONE>(std::time::Duration::from_secs(secs), seed).unwrap();
    println!("one lock: {ONE}, seed {seed}, {counts:?}");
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
fn one_lock() {
    weather::<true>(2)
}
