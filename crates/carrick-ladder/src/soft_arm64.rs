//! Which tests with a machine run on arm64 Linux, where our own CPU is the only one. The program `soft-arm64` runs them,
//! and `tests/soft_arm64.rs` looks that each such file has its place here.

/// A file of tests, and the package that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TestFile {
    pub package: &'static str,
    pub name: &'static str,
}
const fn ladder(name: &'static str) -> TestFile {
    TestFile {
        package: "carrick-ladder",
        name,
    }
}

/// Every test in them passes there.
pub const RUN: [TestFile; 6] = [
    ladder("linux"),
    ladder("kernel"),
    ladder("kernel_idle_check"),
    ladder("line"),
    ladder("memory"),
    TestFile {
        package: "carrick-bare",
        name: "arm64",
    },
];

/// At least one test in them takes longer than it may, and why. Only a Mac runs them on arm64 until then. This list may
/// get shorter, never longer.
pub const NOT_YET: [(TestFile, &str); 10] = [
    (ladder("children"), "nobody has tried it there"),
    (
        ladder("code"),
        "a page that is mapped just now takes too long",
    ),
    (
        ladder("kernel_family"),
        "a container that ends beside a fork takes too long",
    ),
    (
        ladder("kernel_programs"),
        "a program that computes for 0.1 s on a real CPU takes seconds",
    ),
    (
        ladder("kernel_threads"),
        "two threads that pass a token leave translated code at each call",
    ),
    (
        ladder("ladder"),
        "a storm of calls leaves translated code at each one",
    ),
    (ladder("load"), "each round maps a whole program anew"),
    (
        ladder("shared"),
        "each round flushes the pages that a fork shares",
    ),
    (ladder("space"), "each round flushes a whole address space"),
    (
        TestFile {
            package: "carrick",
            name: "machine",
        },
        "not all of it had a turn",
    ),
];
