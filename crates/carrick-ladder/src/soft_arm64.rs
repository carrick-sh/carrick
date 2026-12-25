//! Which tests with a machine run on arm64 Linux, where our own CPU is the only one. The program `soft-arm64` runs them,
//! and `tests/soft_arm64.rs` looks that each such file has its place here.

use crate::{facts, programs::Case};
use carrick_wire::wrong;
use std::sync::LazyLock;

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
    /// Single tests that take minutes. The part with their file leaves them out.
    pub long: &'static [(TestFile, &'static str)],
    /// Packages whose unit tests belong there too: they start a machine, or are about this CPU's hang limits.
    pub libraries: &'static [&'static str],
}
/// Every test in them passes there. All of them take over half an hour, so each part has a machine of its own.
pub const RUN: [Part; 7] = [
    Part {
        files: &[
            ladder("kernel"),
            ladder("kernel_exec"),
            ladder("line"),
            ladder("slice3"),
        ],
        long: &[(ladder("children"), "storm")],
        libraries: &[],
    },
    Part {
        files: &[ladder("space")],
        long: &[(
            ladder("children"),
            "nothing_is_left_after_two_thousand_children",
        )],
        libraries: &[],
    },
    Part {
        files: &[ladder("children")],
        long: &[],
        libraries: &[],
    },
    Part {
        files: &[ladder("load"), ladder("shared")],
        long: &[],
        libraries: &[],
    },
    Part {
        files: &[
            ladder("copies"),
            ladder("ladder"),
            TestFile {
                package: "carrick",
                name: "machine",
            },
        ],
        long: &[(ladder("forms"), "every_form_of_every_program::as_a_child")],
        libraries: &["carrick", "carrick-bare"],
    },
    Part {
        // Without its long ones, `forms` has only the programs as process 1.
        files: &[
            ladder("exec"),
            ladder("forms"),
            ladder("kernel_programs"),
            TestFile {
                package: "carrick-bare",
                name: "arm64",
            },
        ],
        long: &[],
        libraries: &[],
    },
    Part {
        files: &[
            ladder("code"),
            ladder("embedder"),
            ladder("kernel_family"),
            ladder("kernel_idle_check"),
            ladder("kernel_threads"),
            ladder("linux"),
            ladder("memory"),
            ladder("stumble"),
        ],
        long: &[(
            ladder("forms"),
            "every_form_of_every_program::after_an_exec",
        )],
        libraries: &[],
    },
];
/// They start a machine and don't run there, and this says why not. On arm64 only a Mac runs them.
pub const NOT_YET: [(TestFile, &str); 1] = [(
    ladder("kernel_times"),
    "it isn't built for arm64 Linux. It measures real CPUs, and only when a person asks",
)];

const NEEDS_PLACES: &str = "only a build with planted mistakes has these places";
/// Tests in the files of [`RUN`] that are ignored there, and why. Any other that is ignored turns its part red. So does one of
/// these that runs: then it goes from this list.
pub const IGNORED: [(TestFile, &str, &str); 7] = [
    (
        ladder("slice3"),
        "programs_of_an_official_image",
        "it may ask a registry on the internet",
    ),
    (ladder("space"), "touches_in_time", "it only measures"),
    (
        ladder("stumble"),
        "a_kill_ends_an_exec_at_each_wait",
        NEEDS_PLACES,
    ),
    (
        ladder("stumble"),
        "a_signal_may_come_before_the_end",
        NEEDS_PLACES,
    ),
    (
        ladder("stumble"),
        "every_wait_may_take_a_while",
        NEEDS_PLACES,
    ),
    (
        ladder("stumble"),
        "memory_may_run_out_anywhere",
        NEEDS_PLACES,
    ),
    (
        ladder("stumble"),
        "whatever_is_taken_has_a_place",
        NEEDS_PLACES,
    ),
];

/// What a file of tests has said about them.
#[derive(Debug, Default)]
pub struct Said {
    passed: u32,
    ignored: u32,
    names: Vec<String>,
}
impl Said {
    /// Reads the next line of its output.
    pub fn read(&mut self, line: &str) {
        // `test a_name ... ignored, a reason`
        if let Some((name, end)) =
            (line.strip_prefix("test ")).and_then(|it| it.split_once(" ... "))
            && (end == "ignored" || end.starts_with("ignored, "))
        {
            self.names.push(name.to_owned())
        }
        // `test result: ok. 12 passed; 0 failed; 1 ignored; ...`
        for sum in
            (line.strip_prefix("test result: ok. ").into_iter()).flat_map(|it| it.split("; "))
        {
            let number = |what| Some(sum.strip_suffix(what)?.parse::<u32>().expect("a number"));
            self.passed += number(" passed").unwrap_or(0);
            self.ignored += number(" ignored").unwrap_or(0);
        }
    }
    /// How many tests have passed, if that is all of them but for those in [`IGNORED`]. A file without any for this CPU
    /// would be green too, and would say nothing.
    pub fn passed(&self, package: &str, name: &str) -> Result<u32, String> {
        let mut names: Vec<_> = self.names.iter().map(String::as_str).collect();
        names.sort_unstable();
        if names.len() != self.ignored as usize {
            return Err(format!("it ignores {}, and names {names:?}", self.ignored));
        }
        let its = |file: TestFile| file.package == package && file.name == name;
        let mut may: Vec<_> = (IGNORED.into_iter())
            .filter(|&(file, ..)| its(file))
            .map(|(_, test, _)| test)
            .collect();
        may.sort_unstable();
        if names != may {
            return Err(format!("it ignores {names:?}, and `IGNORED` has {may:?}"));
        }
        match self.passed {
            0 => Err("it has no tests for this CPU".to_owned()),
            passed => Ok(passed),
        }
    }
}

/// Cases that `tests/forms.rs` leaves out there, and there only, because each takes over 20 s in each form. None gave a wrong
/// answer. This list may get shorter, never longer.
static TOO_SLOW: LazyLock<Vec<(&str, &str)>> =
    LazyLock::new(|| facts::each(|facts| facts.too_slow_on_soft_arm64));
/// The names of those that are left out, wherever this runs.
pub fn too_slow() -> impl Iterator<Item = &'static str> {
    let old = wrong!(ASlowOneIsNoCase).then_some("ppid");
    TOO_SLOW.iter().map(|&(name, _)| name).chain(old)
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

/// What a run of this whole file leaves out, because another part runs it.
pub fn left_out(file: TestFile) -> Vec<&'static str> {
    let long = RUN.iter().flat_map(|part| part.long);
    let its = long.filter(|&&(of, _)| of == file).map(|&(_, test)| test);
    let its = its.filter(|&test| !(wrong!(ALongTestRunsTwice) && test == "storm"));
    let lost = wrong!(ALongTestIsLost).then_some("thousand");
    its.chain(lost).collect()
}

/// These start no machine, on no CPU, or are only for x86-64 or for real Linux. Each file is on this list or on one of the
/// two above.
pub const NO_MACHINE: &[TestFile] = &[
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
    ladder("ask_linux"),
    ladder("bare"),
    ladder("container"),
    ladder("fake_cpu"),
    ladder("fake_kernel"),
    ladder("fake_linux"),
    ladder("fake_memory"),
    ladder("fake_programs"),
    ladder("fake_threads"),
    ladder("facts"),
    ladder("features"),
    ladder("files"),
    ladder("fits"),
    ladder("habits"),
    ladder("images"),
    ladder("inputs"),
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
    ladder("to_facts"),
];
