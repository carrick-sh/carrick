//! What can go wrong in `early`, and who notices.
carrick_wire::mistakes! {
    /// The longer time that `starts` needs on our own arm64 CPU goes to every case. So one that hangs is noticed later.
    AnyCaseHasLonger => ["carrick-ladder early::tests::only_starts_has_longer_and_only_on_our_arm_cpu"
        says "who has longer there"];
    /// `starts` has the longer time on every CPU.
    StartsHasLongerAnywhere => ["carrick-ladder early::tests::only_starts_has_longer_and_only_on_our_arm_cpu"
        says "who has longer elsewhere"];
    /// `starts` has as long as the others on our own arm64 CPU, and a slow machine of GitHub's needs more.
    StartsHasNoLonger => ["carrick-ladder early::tests::only_starts_has_longer_and_only_on_our_arm_cpu"
        says "who has longer there"];
    /// A program of a slice prints what it does on Linux, and makes a call that nobody has written. Nobody hears of that.
    AnUnknownCallIsFine => ["carrick-ladder early::tests::whatever_runs_makes_no_unknown_call"
        says "one that runs, with an unknown call"];
    /// A program of a later slice is on none of our lists, so its slice begins without a record of it.
    EarlyListForgetsOne => ["carrick-ladder early::the_lists_are_the_page"
        says "ours, and the page's"];
    /// A case stands on the list of those that must pass, and on that of a slice that hasn't begun.
    ACaseIsOnBothLists => ["carrick-ladder early::what_must_pass_isnt_only_recorded"
        says "these must pass, and are only recorded"];
    /// A case waits for a later slice, and keeps its own slice early for as long. So nobody ever has to run the others.
    ACaseForLaterCounts => ["carrick-ladder early::a_case_for_later_keeps_no_slice_early"
        says "`openempty` is for later"];
    /// A case waits for a later slice, and that one never hears of it.
    NobodyAsksForItAgain => ["carrick-ladder early::a_case_for_later_keeps_no_slice_early"
        says "`openempty` waited for slice 4"];
    /// A case says which slice it's for, and that slice has no list.
    ASliceHasNoList => ["carrick-ladder every_case_is_on_a_list" says "nobody runs these"];
    /// A case runs already, and only slice 3's do so in a test. So nobody hears if carrick loses one of another slice.
    OnlyATriedSliceIsRun => ["carrick-ladder every_case_is_on_a_list" says "nobody runs these"];
}
