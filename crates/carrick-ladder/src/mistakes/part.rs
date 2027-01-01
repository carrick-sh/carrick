//! What can go wrong in `part`, and who notices.
carrick_wire::mistakes! {
    /// The parts in which GitHub asks Linux aren't all cases, so nobody asks about some.
    ThePartsLeaveOneOut => ["carrick-ladder part::tests::the_parts_are_all_cases"
        says "in 1 parts"];
    /// A test that asks Linux has another name now, so GitHub's job runs none and says that all is well.
    ATestThatAsksHasGone => ["carrick-ladder part::tests::a_test_that_has_gone_is_missed"
        says "renamed"];
    /// The night leaves out a part of a long case, and nobody hears of it.
    TheNightForgetsAPart => ["carrick-ladder part::tests::the_night_tries_each_part_of_the_long_cases" says "a part is never tried"];
    /// CI starts fewer parts than there are, and nobody tries what the others have.
    APartNeedntStart => ["carrick-ladder part::tests::a_job_has_all_its_parts"
        says "one part is missing"];
    /// CI runs the tests in parts, and a file of them is in none.
    AFileIsInNoPart => ["carrick-ladder every_test_is_in_one_part" says "stumble: in 0 parts"];
    /// A part leaves out some tests by their names, and nobody asks who has them.
    AHalfIsAWhole => ["carrick-ladder two_halves_are_one_part" says "the tests with a word are lost"];
    /// A bare word before `--` chooses among tests unnoticed.
    ABareWordIsFine => ["carrick-ladder two_halves_are_one_part" says "a bare word before --"];
    /// The workflow doesn't start the parts of the tests that the script names, and nobody says so.
    APartOfTheChecksIsForgotten => ["carrick-ladder part::tests::a_workflow_that_forgets_the_checks_is_noticed"
        says "forgotten"];
    /// The workflow starts the parts of the tests, but for one that another line takes away.
    APartOfTheChecksIsLeftOut => ["carrick-ladder part::tests::a_workflow_that_leaves_a_part_out_is_noticed"
        says "left out"];
    /// A file looks like tests, and no program has it. Nobody says so.
    AFileOfTestsIsLost => ["carrick-ladder part::tests::a_file_of_tests_that_nobody_compiles_is_noticed"
        says "nobody compiles these"];
    /// An arm64 test step is dropped from `checks.yml`, and the workflow check doesn't notice.
    AnArm64StepIsMissed => ["carrick-ladder part::tests::arm64_jobs_run_all_their_steps"
        says "dropped step must be noticed"];
}
