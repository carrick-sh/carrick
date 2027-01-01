//! What can go wrong in `soft_arm64`, and who notices.
carrick_wire::mistakes! {
    /// A test is ignored on arm64 Linux with no word about it, and the only job that has such a CPU is green.
    NobodySaysWhy => ["carrick-ladder only_those_that_say_why_may_be_ignored" says "nobody says why"];
    /// That job is green whatever its tests ignore.
    AnyoneMayBeIgnored => ["carrick-ladder only_those_that_say_why_may_be_ignored" says "nobody says a word"];
    /// A case that is too slow for our own arm64 CPU is gone, and its name still stands there.
    ASlowOneIsNoCase => ["carrick-ladder whoever_is_too_slow_is_a_case" says "no case has these names"];
    /// The part with its file leaves a test out, and no other part has it.
    ALongTestIsLost => ["carrick-ladder every_long_test_runs_once" says "left out, and in no part"];
    /// The part with a long test's file runs it too. That costs minutes, and nobody hears of it.
    ALongTestRunsTwice => ["carrick-ladder every_long_test_runs_once" says "runs with its file too"];
}
