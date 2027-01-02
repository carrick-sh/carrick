//! What can go wrong in `named`, and who notices.
carrick_wire::mistakes! {
    /// The runner doesn't say which case has to notice a mistake. So whichever comes first does, and the words are another one's.
    AnyCaseMayNotice => ["carrick-ladder named::tests::a_list_names_the_case" says "any case may notice it"];
    /// A list names the case in which the kernel crashes, and the runner doesn't see that it's one. So the test goes through all others first.
    ACrashIsNobodysCase => ["carrick-ladder named::tests::a_list_names_the_case" says "all others run before the one that crashes"];
    /// The runner names a case that the test doesn't have, and the test runs nothing and passes.
    NobodyHasThisCase => ["carrick-ladder named::tests::a_case_that_nobody_has_is_no_pass" says "it would run nothing and pass"];
    /// Somebody has tried a mistake by hand, and `CARRICK_CASE` is still set. An ordinary run goes through that case alone and passes.
    ALeftoverCaseCounts => ["carrick-ladder named::tests::only_a_run_with_a_mistake_has_one_case"
        says "an ordinary run leaves cases out"];
    /// Without a mistake one place is enough too, so the test passes and has gone nowhere else.
    APlaceAloneWillDo => ["carrick-ladder named::tests::only_a_mistake_has_one_place" says "a healthy kernel passes at one place"];
    /// A list doesn't name the place where memory has to run out. So chance finds one, and the words are another one's now and then.
    ChanceMayFindThePlace => ["carrick-ladder named::tests::a_list_names_the_place_that_chance_may_miss"
        says "chance finds the place"];
    /// The list names a call that only x86-64 has. Here all is well, and on a Mac nobody notices the mistake.
    EveryCallIsThere => ["carrick-ladder named::tests::a_list_names_the_place_that_chance_may_miss"
        says "a call that this CPU hasn't got"];
    /// A new program is tried at some places like all the others, so another choice makes the next pull request red.
    ChanceDecidesAboutNewOnes => ["carrick-ladder named::tests::a_new_program_runs_alone_too" says "chance decides about a new one"];
    /// Each part of a run tries every case of a new program alone, and not only its share. For one with a long case that takes a part past its limit.
    EachPartTriesAllNewCases => ["carrick-ladder named::tests::all_parts_together_try_each_new_case_once" says "each new case runs once in"];
    /// A case of a new program fails alone, and nobody hears why until all others have run. If the job is ended before that, nobody ever does.
    ItsWordsComeAtTheEnd => ["carrick-ladder named::tests::the_last_run_alone_can_be_the_bad_one" says "only the end says why it failed"];
    /// All places of a long case take longer than a test may, and a pull request that changes it runs into the limit.
    ALongOneRunsAlone => ["carrick-ladder named::tests::a_new_program_runs_alone_too" says "a long one would run into the limit"];
    /// A run has tried a quarter of a case's places, and its last words don't say so.
    APartLooksWhole => ["carrick-ladder named::tests::a_part_says_that_it_is_one" says "it looks like a whole run"];
    /// The runner says a test which case is alone, and the test still tries only some of it.
    ChanceDecidesAboutOneAlone => ["carrick-ladder a_program_alone_stumbles_at_every_place" says "it has left some out"];
    /// A new program goes wrong alone, and all is well because the others did it right before.
    NobodyHearsOfARunAlone => ["carrick-ladder named::tests::the_last_run_alone_can_be_the_bad_one" says "nobody hears of it"];
    /// A new program of a later slice runs already, and nobody tries it beside busy processes. The text doesn't say so either.
    WhatRunsAlreadyMayFail => ["carrick-ladder named::tests::a_later_case_waits" says "nobody runs it beside busy processes"];
    /// A case that still misses a call stumbles too, and no record says what is right for it there.
    WhoeverWaitsStumblesToo => ["carrick-ladder named::tests::whoever_waits_doesnt_stumble" says "a case that still misses a call stumbles"];
    /// Each of the tests that share the new cases counts only its own, so together they try too many alone.
    EachPartCountsForItself => ["carrick-ladder named::tests::a_new_program_runs_alone_too" says "each part counts for itself"];
    /// Three tests share the programs that stumble. None of them has this one.
    AProgramIsInNoShare => ["carrick-ladder named::tests::each_program_is_in_one_share" says "a program is in no share, or in two"];
    /// The text says nothing of the cases that nobody can check yet.
    NobodySaysWhoWaits => ["carrick-ladder named::tests::a_later_case_waits" says "nobody hears of the later ones"];
    /// A single failing case (such as the last one, or one that ends by its time limit) is dropped and the test passes.
    ASingleFailureIsLost => ["carrick-ladder named::tests::run_cases_reports_all_failures_and_untried" says "a single failing case still fails the test"];
    /// When the time budget runs out after a failure, the summary does not say how many cases were not tried.
    UntriedCasesGoUnmentioned => ["carrick-ladder named::tests::run_cases_reports_all_failures_and_untried" says "untried cases are counted in the summary"];
    /// Without a planted mistake, `run_cases` stops at the first failing case instead of naming all of them.
    RunCasesStopsAtFirst => ["carrick-ladder named::tests::run_cases_reports_all_failures_and_untried" says "run_cases runs past the first failure"];
    /// Putting the CPU count between the case name and its reason breaks witnesses matching `NAME: not as on Linux`.
    CpusBeforeReason => ["carrick-ladder named::tests::run_cases_reports_all_failures_and_untried" says "nothing stands between the case name and its reason"];
}
