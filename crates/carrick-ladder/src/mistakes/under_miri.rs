//! What can go wrong in `under_miri`, and who notices.
carrick_wire::mistakes! {
    /// Somebody renames a test that Miri runs, and hears of it only from CI.
    ATestThatMiriRanHasGone => ["carrick-ladder under_miri::tests::a_test_that_miri_should_run_is_there"
        says "Miri runs what isn't there"];
    /// A test stands behind the last part, below our lists of mistakes. `miri.sh` never comes to it, and all is well.
    NobodyReadsBehindTheMistakes => ["carrick-ladder under_miri::tests::a_test_behind_the_mistakes_is_an_error"
        says "it counts as one that runs"];
    /// A test is for Miri only, and stands in no part. So nobody ever runs it.
    NobodyWaitsForMiri => ["carrick-ladder under_miri::tests::a_test_that_only_miri_runs_is_missed"
        says "nobody misses it"];
    /// The workflow has no step any more for what Miri looks at, and all is well.
    APartOfMirisIsForgotten => ["carrick-ladder under_miri::tests::a_workflow_that_forgets_miri_is_an_error"
        says "nobody misses `"];
}
