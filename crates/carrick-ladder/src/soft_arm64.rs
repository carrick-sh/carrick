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
pub const RUN: [TestFile; 12] = [
    ladder("linux"),
    ladder("exec"),
    ladder("kernel_exec"),
    ladder("copies"),
    ladder("kernel"),
    ladder("kernel_idle_check"),
    ladder("kernel_threads"),
    ladder("line"),
    ladder("load"),
    ladder("memory"),
    TestFile {
        package: "carrick",
        name: "machine",
    },
    TestFile {
        package: "carrick-bare",
        name: "arm64",
    },
];

/// The packages whose unit tests start a machine too. They all pass there.
pub const LIBRARIES: [&str; 1] = ["carrick"];

/// At least one test in them was still going after 20 s on GitHub's Arm machine, or didn't get to run there, and this says
/// which. None gave a wrong answer. Until they are done sooner, only a Mac runs these files on arm64. This list may get
/// shorter, never longer.
pub const NOT_YET: [(TestFile, &str); 8] = [
    (
        ladder("children"),
        "its programs have 15,000 children one after the other, or send a byte back and forth 120,000 times",
    ),
    (
        ladder("code"),
        "`a_page_mapped_just_now` maps and flushes a million times, and each flush stops every CPU",
    ),
    (
        ladder("kernel_family"),
        "`a_container_ends_as_a_process_forks` waits until a fork has committed 16 times between two portions of its container's end. The end takes 0.2 ms, and a fork takes longer to get that far, so they hardly ever meet",
    ),
    (
        ladder("kernel_programs"),
        "`a_call_sets_a_time` counts to 537 million 20 times, and two others start thousands of programs",
    ),
    (
        ladder("ladder"),
        "six tests with millions of calls didn't get to run, and each call leaves translated code",
    ),
    (
        ladder("shared"),
        "it takes minutes: each fork flushes the pages that it shares, and each flush stops every CPU",
    ),
    (
        ladder("space"),
        "`a_space_gives_back_every_frame` and `more_than_64_pages_go_in_turns` flush all the time",
    ),
    // The list got longer by this one, because the file is new: nothing that ran there has stopped.
    (
        ladder("stumble"),
        "it isn't built for arm64 Linux, so no test in it got to run there. Three of them need planted mistakes, and the fourth is `whoever_runs_stumbles_too`",
    ),
];

/// These start no machine, on no CPU, or are only for x86-64 or for real Linux. Each file is on this list or on one of the two
/// above.
pub const NO_MACHINE: [TestFile; 25] = [
    TestFile {
        package: "carrick-bare",
        name: "host",
    },
    TestFile {
        package: "carrick-bare",
        name: "kvm",
    },
    TestFile {
        package: "carrick-bare",
        name: "meeting",
    },
    ladder("bare"),
    ladder("container"),
    ladder("fake_cpu"),
    ladder("fake_kernel"),
    ladder("fake_linux"),
    ladder("fake_memory"),
    ladder("fake_programs"),
    ladder("fake_threads"),
    ladder("features"),
    ladder("fits"),
    ladder("habits"),
    ladder("interface"),
    ladder("jobs"),
    ladder("last_count"),
    ladder("layers"),
    ladder("limits"),
    ladder("long_calls"),
    ladder("native"),
    ladder("plant"),
    ladder("soft_arm64"),
    ladder("soft_x86"),
    ladder("streams"),
];
