//! What can go wrong in `random`, and who notices.
carrick_wire::mistakes! {
    /// The known Linux 6.12 poll-after-failed-write rule excuses any poll revents mismatch.
    KnownRuleExcusesAnyPollDiff => ["carrick-ladder known_rule_poll_after_failed_write_counts_and_is_strict"
        says "known rule must not excuse other poll bits"];
    /// The 1-in-100 discarded-sequence limit is ignored.
    DiscardLimitIgnored => ["carrick-ladder discard_rate_limit_enforces_one_in_hundred"
        says "over 1 in 100 discarded must fail"];
    /// The 1-in-100 stopped-early-sequence limit is ignored.
    StoppedEarlyLimitIgnored => ["carrick-ladder stopped_early_rate_limit_enforces_one_in_hundred"
        says "over 1 in 100 stopped early must fail"];
    /// Two players that both exit early with a non-zero error code count as agreement.
    InvalidOutcomeCountsAsEqual => ["carrick-ladder invalid_outcomes_never_count_as_agreement"
        says "both exited 12 must not count as agreement"];
    /// A sequence that stopped early on Linux < 7.0 counts as equal instead of not-compared-to-end.
    StoppedEarlyCountsAsEqual => ["carrick-ladder review::a_wrong_flag"
        says "stopped early must not count as equal"];
    /// Carrick's kernel stops, and a public log says with which seed and which steps.
    EverybodyReadsOfAStop => ["carrick-ladder nobody_reads_how_the_kernel_stopped"
        says "a public log has"];
    /// Whoever sleeps in a read of their input is taken for one who waits forever. But its other end is still open somewhere, and goes soon.
    TheInputNeverEnds => ["carrick-ladder whoever_reads_their_input_doesnt_wait_forever" says "its input can still end"] only_on "x86_64";
}
