//! Which tests with a machine run on arm64 Linux, where our own CPU is the only one. The program `soft-arm64` runs them,
//! and `tests/soft_arm64.rs` looks that each such file has its place here.

use crate::{
    facts,
    plant::{Report, TestBinary},
    programs::Case,
    sources::{Build, Program, Test},
};
use carrick_wire::{Planted, Witness, wrong};
use std::{collections::BTreeSet, sync::LazyLock};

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
            ladder("load"),
            ladder("slice3"),
            ladder("stacks"),
        ],
        long: &[
            (ladder("children"), "storm"),
            (ladder("children"), "two_parents_end_at_the_same_moment"),
        ],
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
        files: &[ladder("shared")],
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
            ladder("moves"),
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

/// The tests of this program that arm64 Linux ignores, by what our sources say. Each of them has its reason beside it.
///
/// # Errors
/// If one has none.
pub fn ignored<'a>(
    tests: &'a [Test],
    package: &str,
    of: &Program,
) -> Result<BTreeSet<&'a str>, String> {
    let its = (tests.iter())
        .filter(|test| test.name.split(' ').next() == Some(package) && test.of == *of)
        .filter_map(|test| Some((test, test.ignored_on(Build::ARM_LINUX)?)));
    its.map(|(test, ignore)| match ignore.why {
        None if !wrong!(NobodySaysWhy) => Err(format!(
            "{}: arm64 Linux ignores `{}`, and nobody says why. Write `ignore = \"the reason\"`",
            test.at, test.name
        )),
        _ => Ok(test.path()),
    })
    .collect()
}

/// What a file of tests has said about them.
#[derive(Debug, Default)]
pub struct Said {
    passed: u32,
    ignored: u32,
    names: BTreeSet<String>,
}
impl Said {
    /// Reads the next line of its output.
    pub fn read(&mut self, line: &str) {
        // `test a_name ... ignored, a reason`
        if let Some((name, end)) =
            (line.strip_prefix("test ")).and_then(|it| it.split_once(" ... "))
            && (end == "ignored" || end.starts_with("ignored, "))
        {
            self.names.insert(name.to_owned());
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
    /// How many tests have passed, if that is all of them but these, which [`ignored`] has found. One that a macro makes isn't
    /// among them, so it may not be ignored. A file without any test for this CPU would be green too, and would say nothing.
    pub fn passed(&self, may: &BTreeSet<&str>) -> Result<u32, String> {
        let names: BTreeSet<_> = self.names.iter().map(String::as_str).collect();
        if names.len() != self.ignored as usize {
            return Err(format!("it ignores {}, and names {names:?}", self.ignored));
        }
        if names != *may && !wrong!(AnyoneMayBeIgnored) {
            return Err(format!("it ignores {names:?}, and its source {may:?}"));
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
    ladder("frames"),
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
    ladder("workflows"),
];

/// Does the program `soft-arm64` run this one?
fn runs_there(binary: &TestBinary) -> bool {
    let is_a_file = |part: &Part| {
        let mut its = part.files.iter();
        its.any(|file| file.package == binary.package && file.name == binary.target)
    };
    let is_a_library = |part: &Part| {
        part.libraries.contains(&&binary.package[..])
            && binary.target == binary.package.replace('-', "_")
    };
    RUN.iter().any(|part| is_a_file(part) || is_a_library(part))
}
/// The packages that have such tests.
pub fn packages() -> BTreeSet<&'static str> {
    let files = RUN.iter().flat_map(|part| part.files);
    let libraries = RUN.iter().flat_map(|part| part.libraries).copied();
    files.map(|file| file.package).chain(libraries).collect()
}
/// Is this `package test::path` in one that starts a machine there?
pub fn has_a_machine(binaries: &[TestBinary], test: &str) -> bool {
    test.split_once(' ').is_some_and(|(package, path)| {
        let mut its = (binaries.iter()).filter(|it| it.package == package && runs_there(it));
        its.any(|it| it.tests.contains(path))
    })
}
/// What a Mac tries on its machine, for our own CPU: each mistake with those of its tests that start one. The others say the same on
/// any CPU, and the job `mistakes` runs them.
pub fn tried_with_a_machine(all: &[Planted], binaries: &[TestBinary]) -> Vec<Planted> {
    let on_a_mac = |mistake: &&Planted| mistake.only_on.is_none_or(|cpu| cpu == "aarch64");
    let with_its_tests = |mistake: &Planted| {
        let its = (mistake.tests.iter()).filter(|witness| has_a_machine(binaries, witness.test));
        // They live for as long as the program that plants them.
        let tests: &'static [Witness] = its.copied().collect::<Vec<_>>().leak();
        (!tests.is_empty()).then_some(Planted { tests, ..*mistake })
    };
    (all.iter().filter(on_a_mac))
        .filter_map(with_its_tests)
        .collect()
}
/// What our own CPU doesn't notice has its reason in its list, [`Planted::soft_misses`], and nothing else has one. Then it's no error
/// that nobody noticed it. Returns those that only a Mac notices.
pub fn explained(all: &[Planted], report: &mut Report) -> Vec<(&'static str, &'static str)> {
    let mut only_a_mac = Vec::new();
    if report.not_tried > 0 {
        return only_a_mac;
    }
    for &Planted {
        name, soft_misses, ..
    } in all
    {
        let is_noticed = report.noticed.contains(&name);
        let is_its = |error: &String| error.split_once(": ").is_some_and(|(it, _)| it == name);
        match soft_misses {
            Some(why) if is_noticed && !wrong!(AnOldReasonStays) => report.errors.push(format!(
                "{name}: our own arm64 CPU notices it. So it isn't true any more that {why:?}. Take that `soft_misses` away"
            )),
            Some(why) if !is_noticed => {
                report.errors.retain(|error| !is_its(error));
                only_a_mac.push((name, why))
            }
            None if !is_noticed && wrong!(AnyMissIsFine) => {
                report.errors.retain(|error| !is_its(error))
            }
            None if !is_noticed => {
                for error in report.errors.iter_mut().filter(|error| is_its(error)) {
                    *error += "\nSo only a Mac notices this. Mend the test, or say why beside the mistake: `soft_misses \"the reason\"`"
                }
            }
            Some(_) | None => {}
        }
    }
    only_a_mac
}
