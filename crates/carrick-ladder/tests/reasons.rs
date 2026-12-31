//! Every place where the kernel stops itself says why no program gets there. [`carrick_ladder::reasons`] has the rules.
//!
//! ```sh
//! cargo test --locked -p carrick-ladder --test reasons -- --nocapture   # prints all of them
//! ```
use carrick_frames::{Build, build};
use carrick_ladder::{
    reasons::{At, Found, Mistake, mistakes, promises, stops_in},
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
    Option::expect(there, "it is there"); //~ this stops, and gives no reason
    unsafe { core::hint::unreachable_unchecked() }; //~ this stops, and gives no reason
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
    ($it:ident) => { $it.unwrap() }; //~ hides where it is
    (by name) => { Option::expect(None, "") }; //~ hides where it is
    (unchecked) => { unsafe { unreachable_unchecked() } }; //~ hides where it is
    (fn) => { #[track_caller] fn made() {} }; //~ `track_caller` hides where this stops
    (attribute) => { #[expect(dead_code, reason = "it's no call")] fn made() {} };
    (good) => { $crate::builds_if(true, "yes") };
}
#[track_caller] //~ `track_caller` hides where this stops
fn has_the_place_of_its_caller(table: &[u8]) -> u8 { table[0] }
#[cfg_attr(debug_assertions, track_caller)] //~ `track_caller` hides where this stops
fn only_in_a_checked_build() {}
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

/// Rust gives a sum the place where it begins. If an index begins there too, that may be what stops.
#[test]
fn an_index_doesnt_pass_for_a_sum() {
    let mut found = Found::default();
    found.gives_reasons("crates/example");
    let text = "fn sums(table: &[u8], one: u8) -> u8 {\n\
                table[0] + 1;\n\
                one + table[0];\n\
                one / one\n\
                }";
    found.read("crates/example/src/lib.rs", text).unwrap();
    let at = |line, column| At {
        file: "crates/example/src/lib.rs".into(),
        line,
        column,
    };
    // The kernel can stop at the first sum, at the second one and its index, and at the division.
    let unknown = found.unknown(&[at(2, 1), at(3, 1), at(3, 7), at(4, 1)].into());
    let is_named = |at: At| unknown.iter().any(|it| it.starts_with(&format!("{at}: ")));
    assert!(is_named(at(2, 1)), "an index passes for a sum");
    assert!(is_named(at(3, 7)), "an index passes");
    assert_eq!(unknown.len(), 2, "a sum is only listed: {unknown:?}");
}

/// It has functions of its own with these names. `carrick-guest-linux` had one when this came to it.
#[test]
fn a_crate_without_the_promise_may_use_the_names() {
    let mut found = Found::default();
    let text = "fn faults(why: u8) -> u8 { because(why) + law(why, 2) }";
    found.read("crates/example/src/lib.rs", text).unwrap();
    let wrong = found.wrong(&[], &[]);
    assert!(
        wrong.is_empty(),
        "nobody has promised anything here: {wrong:?}"
    );
}

/// Around a sum or an index, Rust gives the place of the parenthesis.
#[test]
fn a_parenthesis_belongs_to_what_is_in_it() {
    let mut found = Found::default();
    found.gives_reasons("crates/example");
    let text = "fn sums(table: &[u8], one: u8) -> u64 {\n\
                (one + one) as u64;\n\
                ((-one)) as u64;\n\
                (table[0]) + 1;\n\
                (table[0] + 1) as u64\n\
                }";
    found.read("crates/example/src/lib.rs", text).unwrap();
    let at = |line, column| At {
        file: "crates/example/src/lib.rs".into(),
        line,
        column,
    };
    let sums = [at(2, 1), at(3, 1), at(5, 1)];
    let unknown = found.unknown(&sums.into());
    assert!(
        unknown.is_empty(),
        "a sum in parentheses is refused: {unknown:?}"
    );
    // The first one has the place of its sum, and the second one its own.
    let unknown = found.unknown(&[at(4, 1), at(5, 2)].into());
    assert_eq!(unknown.len(), 2, "an index in parentheses passes for a sum");
}

/// Whoever promises its reasons is looked at, or it's an error.
#[test]
fn no_promise_is_lost() {
    let says = |linted: &str, promise: &str| promises(&format!("linted = [{linted}]\n{promise}\n"));
    assert_eq!(
        says("\"host\", \"guest\"", "gives_reasons = true"),
        Ok(true)
    );
    assert_eq!(says("\"guest\"", "# gives_reasons = true"), Ok(false));
    assert_eq!(says("\"host\"", ""), Ok(false));
    for odd in [
        "gives_reasons=true",
        "gives_reasons = true # all of them",
        " gives_reasons = true",
        "gives_reasons = \"yes\"",
    ] {
        assert!(
            says("\"guest\"", odd).is_err(),
            "nobody hears of this promise: {odd}"
        );
    }
    let on_the_host = says("\"host\"", "gives_reasons = true");
    assert!(on_the_host.is_err(), "nobody looks at a crate for the host");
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
        let (reasons, sums) = found.known(stops);
        println!("{cpu}: {reasons} stops here give a reason, and these are sums or divisions:");
        sums.iter().for_each(|at| println!("    {at}"));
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
