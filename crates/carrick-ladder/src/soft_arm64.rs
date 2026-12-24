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

/// Every test in them passes there. All of them take 20 minutes, so GitHub gives each part a machine of its own.
pub const RUN: [&[TestFile]; 4] = [
    &[
        ladder("copies"),
        ladder("kernel"),
        ladder("kernel_family"),
        ladder("kernel_idle_check"),
        ladder("ladder"),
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
    ],
    &[ladder("linux"), ladder("shared")],
    &[ladder("kernel_threads"), ladder("line"), ladder("space")],
    &[ladder("children"), ladder("kernel_programs")],
];

/// The packages whose unit tests start a machine too. They all pass there, in the first part.
pub const LIBRARIES: [&str; 1] = ["carrick"];

/// At least one test in them takes minutes on GitHub's Arm machine, and this says which. None gave a wrong answer. Until
/// they are done sooner, only a Mac runs these files on arm64. This list may get shorter, never longer.
pub const NOT_YET: [(TestFile, &str); 1] = [(
    ladder("code"),
    "`a_page_mapped_just_now` maps and flushes a million times, and each flush stops every CPU",
)];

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
