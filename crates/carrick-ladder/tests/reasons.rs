//! Every place where the kernel stops itself says why no program gets there. [`carrick_ladder::reasons`] has the rules.
//!
//! ```sh
//! cargo test --locked -p carrick-ladder --test reasons -- --nocapture   # prints all of them
//! ```
use carrick_ladder::{
    frames::{Build, build},
    reasons::{Found, Mistake, mistakes, stops_in},
    sources::tests_in,
};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    // Read now, not at build time: a shared target directory may hold another checkout's test.
    let here = std::env::var("CARGO_MANIFEST_DIR").expect("run it with `cargo test`");
    Path::new(&here).join("../..").canonicalize().unwrap()
}
/// What is wrong with a file of a crate that gives its reasons. Each line begins with its place there.
fn wrong_in(text: &str) -> Vec<String> {
    let mut found = Found::default();
    found.gives_reasons("crates/example");
    found.read("crates/example/src/lib.rs", text).unwrap();
    let shows = Mistake {
        name: "example::Breaks".into(),
        says: vec!["it is broken".into()],
    };
    let wrong = found.wrong(&[shows], &tests_in(&root()).unwrap());
    let place = "crates/example/src/lib.rs:";
    let wrong = wrong
        .iter()
        .map(|it| it.strip_prefix(place).unwrap().to_owned());
    wrong.collect()
}
/// Each line that ends with `//~` and some words has them as its finding, and no other line has one.
fn finds_what_is_marked(text: &str) {
    let marked = text.lines().zip(1..).filter_map(|(line, n)| {
        let (_, says) = line.split_once("//~ ")?;
        Some((n, says))
    });
    let mut left = wrong_in(text);
    for (n, says) in marked {
        let its = left
            .iter()
            .position(|it| it.starts_with(&format!("{n}:")) && it.contains(says));
        let its = its.unwrap_or_else(|| panic!("line {n} passes, and not with: {says}\n{left:#?}"));
        left.remove(its);
    }
    assert!(left.is_empty(), "nothing is wrong there: {left:#?}");
}

#[test]
fn every_stop_gives_a_reason() {
    finds_what_is_marked(
        r#"
fn good(there: Option<u8>) {
    must(there, because("it is gone", "the line above has put it there"));
    carrick_wire::reason::stop(because("nobody comes here", "each case above returns"));
    assert_ne(1, 2)
}
fn bad(there: Option<u8>, why: Reason) {
    must(there, "it is gone"); //~ this stop gives no reason
    crate::check(false, GONE.0); //~ this stop gives no reason
    stop(why); //~ this stop gives no reason
    check(there.is_some(), because("it is gone", " ")); //~ this reason says nothing
    check(there.is_some(), because("it is gone", "it is gone")); //~ this reason says nothing
    check(there.is_some(), because("it is gone", WHY)); //~ made of texts
    let kept = because("it is gone", "somebody else sees to it"); //~ belongs into the call
    there.unwrap(); //~ this stops, and gives no reason
    todo!(); //~ this stops, and gives no reason
    matches!(there, Some(_) if { assert!(true); true }); //~ hides where it is
    vec![unreachable!()]; //~ this stops, and gives no reason
    laid_out(true); //~ only a `const` may ask the compiler
}
const SHARED: Reason = because("it is gone", "somebody else sees to it"); //~ belongs into the call
const _: () = laid_out(size_of::<u8>() == 1);
const fn asks() { builds_if(true, "a `const` calls this") }
const ONE: NonZeroU8 = NonZeroU8::new(1).unwrap();
macro_rules! hides {
    ($it:expr) => { must($it, WHY) }; //~ hides where it is
    () => { panic!("here") }; //~ hides where it is
    (good) => { $crate::builds_if(true, "yes") };
}
#[cfg(test)]
mod tests { fn stops() { panic!() } }
#[cfg(all(carrick_planted, target_arch = "x86_64"))]
fn planted() { panic!() }
#[cfg(not(test))]
fn ships() { panic!() } //~ this stops, and gives no reason
"#,
    );
}

#[test]
fn a_law_has_a_place_and_somebody_shows_it() {
    finds_what_is_marked(
        r#"
const BROKEN: Reason = law("it is broken now", "its owner keeps it whole", "example::Breaks");
const TESTED: Reason = law("two", "a test", "carrick-ladder a_law_has_a_place_and_somebody_shows_it");
const OLD: Reason = law("it is broken, once", "its owner keeps it", "example::Breaks"); //~ nobody relies on OLD any more
const GONE: Reason = law("gone", "its owner keeps it", "example::NotThere"); //~ which isn't there
const RENAMED: Reason = law("renamed", "its owner keeps it", "carrick-ladder no_such_test"); //~ which isn't there
const ANOTHER: Reason = law("another", "its owner keeps it", "example::Breaks"); //~ a test hears "it is broken"
fn relies(there: Option<u8>) {
    must(there, BROKEN);
    must(there, crate::TESTED);
    must(there, GONE);
    must(there, RENAMED);
    must(there, ANOTHER);
    must(there, NOBODYS); //~ NOBODYS is no law
    must(there, law("here", "its owner keeps it", "example::Breaks")); //~ this stop gives no reason
}
"#,
    );
}

/// Then the same for our own sources, and for the kernel that ships. It prints the whole list.
#[test]
fn the_kernel_stops_only_where_somebody_says_why() {
    let root = root();
    let mut found = Found::of_guests(&root).unwrap();
    println!("{}", found.list());
    let wrong = found.wrong(&mistakes(&root).unwrap(), &tests_in(&root).unwrap());
    assert!(wrong.is_empty(), "{wrong:#?}");

    let kernels = build(Build::Ships, "carrick-kernel-linux", "carrick-kernel-linux").unwrap();
    let kernels = kernels.into_iter().map(|(cpu, file)| {
        let stops = stops_in(&file, cpu.machine);
        (
            cpu.name,
            stops.unwrap_or_else(|why| panic!("{}: {why}", cpu.name)),
        )
    });
    let kernels: Vec<_> = kernels.collect();
    for (cpu, stops) in &kernels {
        let [ours, reasons, sums] = found.known(stops);
        println!("{cpu}: of {ours} stops here, {reasons} give a reason, and {sums} are sums");
        let unknown = found.unknown(stops);
        assert!(unknown.is_empty(), "{cpu}: {unknown:#?}");
    }
    // If the reader of the sources misses one, the kernel still has it.
    for (cpu, stops) in &kernels {
        let one = found.forget_one(stops);
        let one = one.unwrap_or_else(|| panic!("{cpu}: no stop of the kernel gives a reason"));
        let unknown = found.unknown(stops);
        let misses = unknown.iter().any(|it| it.starts_with(&format!("{one}: ")));
        assert!(misses, "{cpu}: nobody misses the reason at {one}");
    }
}
