//! What can go wrong in `reach`, and who notices.
carrick_wire::mistakes! {
    /// A pull request changes a test, and the mistakes that this test has to notice are left out.
    ATestsFileDoesntCount => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of crates/carrick-ladder/tests/uses.rs"];
    /// A helper that nobody knows changes, and with it what many tests notice. All their mistakes are left out.
    WhatNobodyKnowsIsNothing => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of ", "carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// A helper of tests has a mistake planted in it, and only a `mod` line in another file says that it's for tests. So it counts as
    /// a part of the product, and what those tests notice is left out.
    AnyModuleShips => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of ", "carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// A test has moved to another package, and nobody says that a mistake still looks for it at the old place.
    AnyNameIsATest => ["carrick-ladder reach::tests::a_mistake_names_a_test_that_is_there" says "one that a macro makes is there"];
    /// The models of one crate have a file in them that belongs to another one's tests. It changes, and only those tests count.
    NobodyBorrowsATest => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of crates/carrick-lends/tests/lent.rs",
        "carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// A document changes, and the rule takes it for one that nobody reads. What its readers notice is left out.
    NobodyReadsADocument => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of docs/the-design.md"];
    /// One pull request in a batch changes the lock file. So everything is in reach, and nobody hears that another one left a
    /// mistake out.
    ABatchIsOneChange => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "nobody hears that a pull request left it out"];
    /// A crate that only tests use changes, and only its own tests count.
    OnlyItsOwnTestsCount => ["carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// Somebody wants to try only the mistakes that a change is about, and waits for an hour.
    EverythingIsNear => ["carrick-ladder reach::tests::a_change_is_about_some_of_what_it_reaches" says "it is about these"];
    /// A workflow calls `mistakes.sh` with something that it doesn't know. Nobody hears of it before somebody starts that workflow.
    AWorkflowMayAskAnything => ["carrick-ladder every_call_of_a_workflow_is_understood" says "it knows no such part"];
    /// Its facts have changed, and the runner has heard of no new program.
    NobodyKnowsWhoIsNew => ["carrick-ladder reach::tests::a_change_of_facts_names_its_program" says "who has changed"];
    /// Somebody changes a comment in a program, and all of its cases run alone, though not a byte of it is another one.
    AnyWordIsAnotherProgram => ["carrick-ladder reach::tests::another_comment_is_no_other_program" says "its bytes are the same"];
    /// All mistakes of a test are left out, and with them the test, which runs nowhere else.
    NobodyRunsItAnyMore => ["carrick-ladder reach::tests::a_test_that_only_a_planted_build_runs_isnt_left_alone"
        says "left: []"];
}
