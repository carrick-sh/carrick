//! What can go wrong in `ready`, and who notices.
carrick_wire::mistakes! {
    /// `ready.sh` calls a head ready that hasn't its base in it, so somebody reviews what never lands like that.
    AnOldBaseWillDo => ["carrick-ladder ready::tests::a_head_without_its_base_isnt_ready" says "an old base"];
    /// Somebody goes on working while `ready.sh` runs. So its tests see other files than the review will, and it says "ready" all the same.
    OnlyTheBeginningCounts => ["carrick-ladder ready::tests::whoever_goes_on_working_hears_of_it" says "somebody has gone on"];
    /// It says nothing of the tests that this machine doesn't run.
    NobodyMissesATest => ["carrick-ladder ready::tests::what_nobody_has_run_is_named" says "a test for another machine"];
    /// It says that all is well with a new program, and not which of its places nobody has tried.
    AllOfItWasTried => ["carrick-ladder ready::tests::what_nobody_has_run_is_named" says "a place that nobody got to"];
    /// It checks files that nobody has committed, and the pull request hasn't got them.
    TheRestIsForgotten => ["carrick-ladder ready::tests::a_head_without_its_base_isnt_ready" says "what nobody has committed"];
    /// A case without a record is ready for its review.
    ARecordMayBeMissing => ["carrick-ladder ready::tests::a_case_without_its_record_is_named" says "a record that has gone"];
    /// A pull request with a missing record starts all the big jobs anyway.
    AMissingRecordStartsEverything => ["carrick-ladder a_missing_record_stops_the_run" says "a missing record must fail"];
    /// Nobody hears that a new test may notice nothing at all.
    NobodyAsksForItsMistake => ["carrick-ladder ready::tests::a_new_test_needs_a_mistake_or_a_reason" says "whom no mistake names"];
    /// Only new tests run beside busy processes, and not those with other lines.
    AChangeIsntSeen => ["carrick-ladder ready::tests::a_new_test_needs_a_mistake_or_a_reason" says "a test that has changed"];
    /// A test that fails now and then passes, because the first run was a good one.
    OneGoodRunIsEnough => ["carrick-ladder ready::tests::one_bad_run_of_ten_is_enough" says "the last run"];
    /// The busy processes go on after everything else has ended.
    TheyStayBusy => ["carrick-ladder ready::tests::nobody_stays_busy" says "they stay busy"];
    /// Half an hour goes by before somebody hears that the tree isn't clean.
    ASlowPointIsTriedAnyway => ["carrick-ladder ready::tests::what_takes_minutes_waits_for_the_rest" says "nobody needs it"];
    /// `ready` ignores a failing GitHub check run and calls the commit green.
    RedCheckIsIgnored => ["carrick-ladder ready::tests::github_checks_reports_red_checks" says "red check"];
    /// `ready` treats a still-running GitHub check as green.
    RunningCheckIsGreen => ["carrick-ladder ready::tests::github_checks_still_running_is_not_ready" says "still running"];
    /// `ready` counts a skipped GitHub job as a green one.
    SkippedCheckIsGreen => ["carrick-ladder ready::tests::github_checks_skipped_is_no_green" says "must never count as green"];
    /// `ready` treats a missing `gh`, failed `gh`, or commit with no check runs as green.
    NoAnswerFromGitHubIsGreen => ["carrick-ladder ready::tests::github_checks_no_pr_or_no_answer_is_not_ready" says "no answer"];
    /// `ready` counts non-quick-set jobs (such as `miri` or `ships`) toward the quick-set green count.
    FullSetCountsForReady => ["carrick-ladder ready::tests::github_checks_only_lints_and_quick_set_count" says "only lints and quick set"];
    /// `ready` reports green even when GitHub's lint jobs have not both passed.
    MissingLintIsGreen => ["carrick-ladder ready::tests::github_checks_requires_lints" says "lints required"];
    /// `ready` reports green even when GitHub's `limits` job has not passed (so other checks may still be pending or failed).
    MissingLimitsIsGreen => ["carrick-ladder ready::tests::github_checks_requires_limits" says "limits required"];
}
