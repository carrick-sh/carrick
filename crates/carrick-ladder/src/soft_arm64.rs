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

/// What one of GitHub's machines runs.
#[derive(Clone, Copy, Debug)]
pub struct Part {
    pub files: &'static [TestFile],
    /// Packages whose unit tests start a machine too.
    pub libraries: &'static [&'static str],
}
/// Every test in them passes there. All of them take 20 minutes, so each part has a machine of its own.
pub const RUN: [Part; 4] = [
    Part {
        files: &[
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
        libraries: &["carrick"],
    },
    Part {
        files: &[ladder("exec"), ladder("linux"), ladder("shared")],
        libraries: &[],
    },
    Part {
        files: &[
            ladder("code"),
            ladder("kernel_threads"),
            ladder("line"),
            ladder("space"),
        ],
        libraries: &[],
    },
    Part {
        files: &[
            ladder("children"),
            ladder("kernel_exec"),
            ladder("kernel_programs"),
        ],
        libraries: &[],
    },
];
/// The part with that number, from 1 on, or all of them if nobody asks for one. None if there is no such part.
pub fn chosen(number: Option<&str>) -> Option<&'static [Part]> {
    const ALL: &[Part] = &RUN;
    let Some(number) = number else {
        return Some(ALL);
    };
    let before: usize = number.parse::<usize>().ok()?.checked_sub(1)?;
    ALL.get(before..)?.get(..1)
}

/// These start no machine, on no CPU, or are only for x86-64 or for real Linux. Each file is on this list or on
/// the one above.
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
