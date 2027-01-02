//! Which tests with a machine run on arm64 Linux, where our own CPU is the only one. The program `soft-arm64` runs them,
//! and `tests/soft_arm64.rs` looks that each such file has its place here.

use crate::{
    facts,
    programs::Case,
    sources::{Build, Program, Test},
};
use carrick_wire::wrong;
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
pub const RUN: [Part; 23] = [
    // 1
    Part {
        files: &[
            ladder("kernel"),
            ladder("kernel_exec"),
            ladder("line"),
            ladder("load"),
            ladder("often"),
            ladder("stacks"),
        ],
        long: &[],
        libraries: &[],
    },
    // 2
    Part {
        files: &[ladder("space")],
        long: &[],
        libraries: &[],
    },
    // 3
    Part {
        files: &[ladder("children")],
        long: &[],
        libraries: &[],
    },
    // 4: copy-on-write shared-memory tests (`shared_objects` is in part 18).
    Part {
        files: &[ladder("shared")],
        long: &[],
        libraries: &[],
    },
    // 5: `ladder` without its longest test (in part 19 with `images` and `machine`).
    Part {
        files: &[ladder("ladder")],
        long: &[],
        libraries: &[],
    },
    // 6: without its long ones, `forms` has only the programs as process 1.
    Part {
        files: &[ladder("forms"), ladder("kernel_programs")],
        long: &[],
        libraries: &[],
    },
    // 7: first half of the kernel-and-memory suite (second half is in part 20).
    Part {
        files: &[
            ladder("elsewhere"),
            ladder("embedder"),
            ladder("kernel_family"),
            ladder("kernel_idle_check"),
            ladder("kernel_members"),
            ladder("kernel_operations"),
            ladder("kernel_threads"),
        ],
        long: &[],
        libraries: &[],
    },
    // 8: `beside` and the lighter `children` thread-cleanup tests (heavier ones are in part 21).
    Part {
        files: &[ladder("beside")],
        long: &[
            (ladder("children"), "thousand"),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_return",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_clone3",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_exit",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_robust",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_rseq",
            ),
        ],
        libraries: &[],
    },
    // 9: `slice3` without the split `cases_that_run_already` and `restarts_is_right` parts (#5935).
    Part {
        files: &[ladder("slice3")],
        long: &[],
        libraries: &[],
    },
    // 10
    Part {
        files: &[],
        long: &[
            (
                ladder("children"),
                "nothing_is_left_after_two_thousand_children",
            ),
            (
                ladder("children"),
                "nothing_is_left_after_two_thousand_clones",
            ),
        ],
        libraries: &[],
    },
    // 11
    Part {
        files: &[],
        long: &[
            (
                ladder("children"),
                "nothing_is_left_of_a_crowd_beside_an_exec",
            ),
            (ladder("children"), "a_signal_at_any_moment"),
        ],
        libraries: &[],
    },
    // 12
    Part {
        files: &[ladder("code")],
        long: &[(ladder("forms"), "every_form_of_every_program::as_a_child")],
        libraries: &[],
    },
    // 13
    Part {
        files: &[
            ladder("asked"),
            ladder("any_calls"),
            ladder("copies"),
            ladder("exec"),
            ladder("killed_calls"),
            ladder("random_calls"),
            ladder("stress"),
            TestFile {
                package: "carrick-bare",
                name: "arm64",
            },
        ],
        long: &[(ladder("children"), "each_timed_program_runs")],
        libraries: &[],
    },
    // 14: split out of `slice3` so no part reaches 60% of its 15-minute limit (#5935).
    Part {
        files: &[],
        long: &[
            (ladder("slice3"), "cases_that_run_already_n_r"),
            (ladder("slice3"), "cases_that_run_already_t_z"),
            (ladder("slice3"), "restarts_is_right_second_17"),
        ],
        libraries: &[],
    },
    // 15
    Part {
        files: &[],
        long: &[
            (ladder("slice3"), "cases_that_run_already_s"),
            (ladder("slice3"), "restarts_is_right_third_16"),
        ],
        libraries: &[],
    },
    // 16: split out of part 1.
    Part {
        files: &[],
        long: &[
            (ladder("children"), "storm"),
            (ladder("children"), "a_storm_on_one_cpu_and_on_many"),
            (ladder("children"), "two_parents_end_at_the_same_moment"),
        ],
        libraries: &[],
    },
    // 17: split out of part 3 (`children`).
    Part {
        files: &[],
        long: &[
            (ladder("children"), "each_eight_cpu_program_runs"),
            (ladder("children"), "each_measured_program_runs"),
        ],
        libraries: &[],
    },
    // 18: shared-object and file-in-memory tests split out of part 4 (`shared`), plus `f..=m` of `slice3`.
    Part {
        files: &[ladder("shared_objects")],
        long: &[(ladder("slice3"), "cases_that_run_already_f_m")],
        libraries: &[],
    },
    // 19: split out of part 5.
    Part {
        files: &[
            // Without the lines of a shell: nobody asks a registry there.
            ladder("images"),
            TestFile {
                package: "carrick",
                name: "machine",
            },
        ],
        long: &[(
            ladder("ladder"),
            "whoever_wants_too_much_ends_and_not_its_parent",
        )],
        libraries: &["carrick", "carrick-bare"],
    },
    // 20: second half of part 7.
    Part {
        files: &[
            ladder("linux"),
            ladder("looks"),
            ladder("memory"),
            ladder("moves"),
            ladder("stumble"),
            ladder("whole_stacks"),
        ],
        long: &[(ladder("space"), "somebody_writes_as_a_page_goes")],
        libraries: &[],
    },
    // 21: heavier `children` thread-cleanup tests split out of part 8.
    Part {
        files: &[],
        long: &[
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_exit_group",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_are_killed",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_execve",
            ),
            (
                ladder("children"),
                "threads_leave_nothing::two_thousand_execve_other",
            ),
        ],
        libraries: &[],
    },
    // 22: split out of parts 10 and 3.
    Part {
        files: &[],
        long: &[
            (
                ladder("forms"),
                "every_form_of_every_program::after_an_exec",
            ),
            (ladder("space"), "a_change_gets_what_came_along"),
        ],
        libraries: &[],
    },
    // 23: split out of part 11.
    Part {
        files: &[],
        long: &[
            (ladder("children"), "programs_from_the_manuals"),
            (ladder("children"), "programs_that_only_need_children"),
            (ladder("space"), "a_long_change_is_one"),
        ],
        libraries: &[],
    },
];
/// They start a machine and don't run there, and this says why not. On arm64 only a Mac runs them.
pub const NOT_YET: [(TestFile, &str); 1] = [(
    ladder("kernel_times"),
    "it isn't built for arm64 Linux. It measures real CPUs, and only when a person asks",
)];

/// Whether this host's CPUs can say where they are when somebody asks them from outside. Only the soft CPU can't as yet.
pub fn cpus_say_where_they_are() -> bool {
    !here()
}
/// The tests that need such an answer. arm64 Linux ignores these and no others, and each says so itself: once that CPU can answer, they go from
/// here.
pub const WANTS_ANSWERS: &[(TestFile, &str)] = &[
    (
        ladder("looks"),
        "a_machine_answers_while_it_sleeps_and_while_it_works",
    ),
    (
        ladder("whole_stacks"),
        "at_the_cpus::whoever_waits_for_the_lock_has_a_name",
    ),
    (
        ladder("whole_stacks"),
        "at_the_cpus::scripts_say_who_waits_on_a_running_machine",
    ),
];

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
    ladder("before_push"),
    ladder("container"),
    ladder("d_scripts"),
    ladder("fake_cpu"),
    ladder("fake_kernel"),
    ladder("fake_linux"),
    ladder("fake_lookout"),
    ladder("fake_memory"),
    ladder("fake_names"),
    ladder("fake_operations"),
    ladder("fake_pipe"),
    ladder("fake_ports"),
    ladder("fake_programs"),
    ladder("fake_threads"),
    ladder("fake_ways"),
    ladder("facts"),
    ladder("features"),
    ladder("files"),
    ladder("fits"),
    ladder("frames"),
    ladder("habits"),
    ladder("inputs"),
    ladder("inside"),
    ladder("interface"),
    ladder("jobs"),
    ladder("last_count"),
    ladder("layers"),
    ladder("limits"),
    ladder("many_times"),
    ladder("long_calls"),
    ladder("most_threads"),
    ladder("native"),
    // The job `only-builds-arm64` runs it there.
    ladder("only_builds"),
    ladder("plant"),
    ladder("reasons"),
    ladder("rebalance"),
    ladder("run_bg"),
    ladder("shell_session"),
    ladder("soft_arm64"),
    ladder("soft_x86"),
    ladder("streams"),
    ladder("stumble_script"),
    ladder("to_facts"),
    ladder("tiers"),
    ladder("workflows"),
];
