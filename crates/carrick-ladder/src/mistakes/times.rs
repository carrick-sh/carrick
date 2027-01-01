//! What can go wrong in `times`, and who notices.
carrick_wire::mistakes! {
    /// A program does fewer rounds on carrick than in Docker, writes as many bytes and ends well. Its time counts, and carrick looks
    /// faster than it is.
    TheLengthIsEnough => ["carrick-ladder times::tests::fewer_rounds_with_as_many_bytes_arent_the_same"
        says "assertion `left == right` failed"];
    /// The turns differ so much that they settle nothing, and the medians decide all the same.
    AnUnevenRunCounts => ["carrick-ladder times::tests::an_uneven_run_is_no_measure"
        says "assertion `left == right` failed"];
    /// Docker's times are taken for carrick's, so a slow carrick is good.
    TheSidesAreSwapped => ["carrick-ladder times::tests::each_side_is_who_it_is"
        says "carrick is slower"];
    /// One program is good, and nobody hears of the one before it that was too slow.
    OneGoodOneIsEnough => ["carrick-ladder times::tests::the_worst_answer_is_the_tools"
        says "one is too slow"];
    /// Two copies of the tool run side by side, and each slows the other down.
    TwoMayTimeAtOnce => ["carrick-ladder times::tests::only_one_times_at_once"
        says "two of them time at once"];
    /// The tree isn't the one that the result names, and the result doesn't say so.
    NobodySaysWhatChanged => ["carrick-ladder times::tests::a_result_names_its_commit"
        says "WITH CHANGES"];
    /// Something runs beside all turns and slows Docker more than carrick, so carrick is good.
    NobodyMissesWhatWasTaken => ["carrick-ladder times::tests::a_steady_load_makes_nobody_good"
        says "Docker lost time"];
    /// Nobody names a program, one of the slice isn't timed yet, and the slice could close.
    NobodyMissesAProgram => ["carrick-ladder times::tests::only_all_of_them_close_a_slice"
        says "assertion `left == right` failed"];
    /// What the first touch took is still in what is said to be the rounds alone.
    TheFirstTouchStaysIn => ["carrick-ladder times::tests::the_first_touch_is_said_by_itself"
        says "assertion `left == right` failed"];
    /// Docker's Linux has no huge pages for `forks`, so its forks take 20 times as long, and carrick is good beside them.
    SmallPagesAreFastEnough => ["carrick-ladder times::tests::without_huge_pages_nobody_is_good"
        says "assertion `left == right` failed: WhoeverAsks"];
    /// The setting is right, and too few huge pages were left. Nobody notices.
    NobodyCountsTheHugePages => ["carrick-ladder times::tests::without_huge_pages_nobody_is_good"
        says "30 of 32"];
    /// `touches` takes new memory in every round, and enough huge pages for one round only looks fine.
    OneRoundOfHugePagesIsEnough => ["carrick-ladder times::tests::every_round_needs_its_huge_pages"
        says "127 for 300 rounds"];
    /// One turn of `touches` had huge pages and the other 9 didn't, and nobody warns.
    OneGoodTurnHidesTheRest => [
        "carrick-ladder times::tests::every_round_needs_its_huge_pages" says "one good turn",
        "carrick-ladder times::tests::half_of_the_turns_need_their_huge_pages" says "good turns"];
    /// A `touches` row took less than a second in Docker or others had the CPUs, and nobody says so.
    AShortMeasureSaysNothing => ["carrick-ladder times::tests::a_short_or_disturbed_measure_says_so"
        says "short run"];
    /// A new page seems to take a second or more, and nobody divides by how many there were.
    OnePageTakesAsLongAsAll => ["carrick-ladder times::tests::a_new_page_has_a_time_of_its_own"
        says "what a page took"];
    /// Nobody names a program, and what a new page costs decides whether the slice closes. No program only touches pages.
    ThePagesDecideToo => ["carrick-ladder times::tests::what_is_only_measured_closes_no_slice"
        says "it would close a slice, or keep it open"];
    /// One thread runs through before the next has begun, and the lock seems to be fast. Nobody sees that it had no work.
    NobodyHearsOfTheCalls => ["carrick-ladder times::tests::a_turn_says_what_was_taken" says "5000 calls"];
    /// Linux lists all its settings and puts the one that holds in brackets. The first one is `always`.
    TheFirstWordIsTheSetting => ["carrick-ladder times::tests::a_setting_is_the_word_in_brackets"
        says "assertion `left == right` failed"];
    /// Carrick has all that a program asks for, and nobody hears that it should be timed now.
    AFinishedOneIsntTimed => ["carrick-ladder whatever_isnt_timed_yet_lacks_something"
        says "hello lacks nothing"];
}
