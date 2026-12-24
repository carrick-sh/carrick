//! Which tests with a machine run on arm64 Linux, where our own CPU is the only one. The program `soft-arm64` runs them,
//! and `tests/soft_arm64.rs` looks that each such file has its place here.

use crate::programs::Case;
use carrick_wire::wrong;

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
/// Every test in them passes there. All of them take over 20 minutes, so each part has a machine of its own.
pub const RUN: [Part; 5] = [
    Part {
        files: &[
            ladder("copies"),
            ladder("kernel"),
            ladder("kernel_family"),
            ladder("kernel_idle_check"),
            ladder("ladder"),
            ladder("load"),
            ladder("memory"),
        ],
        libraries: &[],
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
    Part {
        files: &[
            ladder("forms"),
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
];
/// They start a machine and can't run there yet, and this says why not. Until then only a Mac runs them on arm64.
pub const NOT_YET: [(TestFile, &str); 1] = [(
    ladder("stumble"),
    "it isn't built for arm64 Linux. Three of its tests need planted mistakes, and the fourth is `whoever_runs_stumbles_too`",
)];

/// Cases that `tests/forms.rs` leaves out there, and there only, because each takes over 20 s in each form, and all others
/// together take 2 minutes. None gave a wrong answer. This list may get shorter, never longer.
const TOO_SLOW: [(&str, &str); 3] = [
    ("forks", "it has 15,000 children, one after the other"),
    ("pingpong", "it sends a byte back and forth 120,000 times"),
    ("getrandom", "it fills 32 MiB"),
];
/// Cases that may take longer in `tests/forms.rs` there, and there only, before they count as hanging. This list may get shorter,
/// never longer.
const TAKES_LONGER: [(&str, &str); 1] = [(
    "inherits",
    "it has some 11,500 processes, one after the other. In a child that took between 10 and 20.1 s on GitHub's Arm machines",
)];
/// Is this one of them, on that CPU?
pub fn takes_longer_here(case: &Case) -> bool {
    here() && TAKES_LONGER.iter().any(|(name, _)| *name == case.name)
}
/// The names on both lists, wherever this runs.
pub fn slow_ones() -> impl Iterator<Item = &'static str> {
    too_slow().chain(TAKES_LONGER.into_iter().map(|(name, _)| name))
}
/// The names of those that are left out, wherever this runs.
fn too_slow() -> impl Iterator<Item = &'static str> {
    let old = wrong!(ASlowOneIsNoCase).then_some("ppid");
    TOO_SLOW.into_iter().map(|(name, _)| name).chain(old)
}

/// Is this one of them, on that CPU?
pub fn too_slow_here(case: &Case) -> bool {
    here() && too_slow().any(|name| name == case.name)
}
fn here() -> bool {
    cfg!(all(target_os = "linux", target_arch = "aarch64"))
}

/// The part with that number, from 1 on, or all of them if nobody asks for one. None if there is no such part.
pub fn chosen(number: Option<&str>) -> Option<&'static [Part]> {
    const ALL: &[Part] = &RUN;
    let Some(number) = number else {
        return Some(ALL);
    };
    let before: usize = number.parse::<usize>().ok()?.checked_sub(1)?;
    ALL.get(before..)?.get(..1)
}

/// These start no machine, on no CPU, or are only for x86-64 or for real Linux. Each file is on this list or on one of the
/// two above.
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
