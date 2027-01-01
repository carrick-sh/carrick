//! What can go wrong in `plant`, and who notices.
carrick_wire::mistakes! {
    /// Our runner wants one case with nothing planted, and the test takes that for a name that somebody left behind. So no new program is
    /// ever ready.
    NobodyMeansACaseAlone => ["carrick-ladder a_case_that_somebody_left_behind_is_an_error" says "a case alone"];
    /// The runner takes the list's word for it. So a test that starts a machine runs beside others, and each disturbs the others' counts.
    ABuildMayHaveAMachine => ["carrick-ladder a_build_with_a_machine_is_refused" says "a machine goes unnoticed"];
    /// The runner starts one machine more than it may. On Linux two tests share the CPUs that each wants to itself.
    OneMachineTooMany => ["carrick-ladder only_so_many_machines_run_at_once" says "a machine too many"];
    /// A test needs CPUs that run at the same moment, or has a short limit of its own, and two others with a machine run beside it.
    AnybodyHasNeighbours => ["carrick-ladder some_have_the_host_to_themselves" says "somebody runs beside it"];
    /// Every host runs three tests with a machine at once, and nobody has measured that but on a Mac.
    ThreeMachinesAnywhere => ["carrick-ladder only_a_mac_runs_several_machines" says "how many run at once on linux"];
    /// The runner lets two builds run beside each other. The second waits for the first one's folder, inside its own limit.
    BuildsMeet => ["carrick-ladder builds_never_meet" says "two builds at once"];
    /// The builds start after all others. They go one at a time, so in the end everybody waits for the last ones.
    BuildsGoLast => ["carrick-ladder builds_never_meet" says "a build is among the first"];
    /// Cargo isn't told how many cores it has. So it takes all of them, beside tests that wait for a limit.
    ABuildTakesEveryCpu => ["carrick-ladder a_build_hears_how_many_cores_it_has" says "how many jobs Cargo may start"];
    /// The runner looks for a machine in a test program and never finds one.
    AMachineHasNoName => ["carrick-ladder symbol_links_vm_distinguishes_hypervisor_binaries" says "whether it has a machine"];
    /// Pull requests leave out what they can't reach, and nobody notices that the night doesn't try it either.
    NobodyTriesThemAll => ["carrick-ladder every_part_is_started" says "nobody tries what they leave out"];
    /// The job that tries the mistakes leaves a part out, or is green though one of them is red. Nobody notices.
    WhoTriesThemMayBeExcused => ["carrick-ladder whoever_tries_the_mistakes_has_no_excuse" says "nobody notices"];
    /// The last line of a part says how many mistakes it has tried, and nothing about the cases of new programs.
    NobodyCountsTheNewCases => ["carrick-ladder the_last_line_of_a_part_counts_all_that_it_tried" says "how many new cases"];
    /// No part of a run in parts tries a mistake, and each part is green.
    APartLosesOne => ["carrick-ladder every_mistake_is_in_one_part" says "times instead of once"];
    /// The slowest tests come in one part, and everybody waits for that one.
    TheSlowOnesMeet => ["carrick-ladder every_mistake_is_in_one_part" says "the slow ones meet"];
    /// The longest test has as long as all others, and a slow machine ends it.
    NobodyMayTakeLonger => ["carrick-ladder a_long_test_has_a_longer_limit" says "may take"];
    /// A test fails with nothing planted, and everybody waits until all others have run too.
    ABrokenTestStopsNobody => ["carrick-ladder a_test_that_is_broken_anyway_ends_the_run" says "nobody runs after it"];
    /// A mistake whose witnesses are all skipped on a machine counts as noticed instead of left out.
    AllSkippedCountsAsNoticed => ["carrick-ladder a_mistake_whose_tests_are_all_skipped_is_left_out"
        says "all-skipped mistake must not count as noticed"];
    /// A test has a limit of its own and says that it came close. The runner keeps what a test says, so nobody hears of it.
    NobodyHearsTheTest => ["carrick-ladder whoever_comes_close_to_a_limit_says_so" says "what a test says itself"];
    /// The planted runner ignores a missing `--cfg carrick_planted` flag in `RUSTFLAGS`, so runtime kernel builds run unplanted.
    MissingPlantedFlagIgnored => ["carrick-ladder plant::tests::planted_rustflags_required"
        says "missing carrick_planted flag must be refused"];
    /// Prebuilt manifest loading ignores a commit SHA mismatch.
    WrongCommitIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "wrong commit must be refused"];
    /// Prebuilt manifest loading ignores a binary digest mismatch.
    WrongDigestIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "digest mismatch must be refused"];
    /// Prebuilt manifest loading skips verifying extra binaries (runner, kernels, large-frames, on-linux).
    MissingExtraIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "missing extra must be refused"];
    /// Prebuilt manifest loading skips checking that required kernels (`kernel-test`, `rows`, `memory`, `guest`, `peer`) are in `extras`.
    MissingRequiredKernelIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "missing required kernel must be refused"];
    /// Empty `CARRICK_MISTAKES_PREBUILT_READ`/`WRITE` env var is treated as set instead of unset.
    EmptyPrebuiltVarCountsAsSet => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "empty prebuilt env var must count as unset"];
    /// Setting both `CARRICK_MISTAKES_PREBUILT_READ` and `CARRICK_MISTAKES_PREBUILT_WRITE` is accepted.
    BothPrebuiltVarsAllowed => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "both read and write must be refused"];
    /// `CARRICK_MISTAKES_PREBUILT_WRITE` is accepted alongside a part, lane, `--since`, `--near`, or `--all`.
    WriteWithFilterAllowed => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "write with filter args must be refused"];
    /// A mistakes run whose accounted count (`noticed + left_out`) is less than expected still passes.
    UntriedMistakesPass => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "untried mistakes must be refused"];
    /// `tiers` skips checking that `mistakes-build` writes the pack and `mistakes` reads it.
    MistakesPackWorkflowNotChecked => ["carrick-ladder workflow_pack_lines_are_checked"
        says "workflow without pack wiring must be refused"];
    /// The runner tries a mistake that shows only on GitHub's machines anywhere, and there nobody can notice it.
    AnywhereIsGithub => ["carrick-ladder a_mistake_for_githubs_machines_is_left_out_elsewhere"
        says "who tried it?"];
}
