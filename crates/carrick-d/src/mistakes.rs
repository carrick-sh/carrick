//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// An unknown word in a D script is silently skipped instead of refused before running.
    AnUnknownWordIsIgnored => ["carrick-d unknown_word_is_refused"
        says "unknown word must be refused"];
    /// Updates dropped at the aggregation table limit are hidden instead of counted and shown.
    ADropIsntShown => ["carrick-d table_limit_drops_are_counted_and_shown"
        says "dropped updates must be reported"];
    /// A clause predicate `/.../` is ignored and treated as always true.
    AConditionIsAlwaysTrue => ["carrick-d predicate_filters_events"
        says "predicate must filter out false events"];
    /// Samples are processed in input order instead of sorted by `Look::asked`.
    SamplesArentSortedByTime => ["carrick-d samples_are_sorted_by_time"
        says "samples must be sorted by time"];
    /// Before-against-after diff divides the `after` count by the `before` total.
    ShareAfterUsesBeforeTotal => ["carrick-d diff_after_share_uses_after_total"
        says "after share must use after total"];
    /// Before-against-after diff hides lost samples from its output.
    ComparisonHidesLostSamples => ["carrick-d diff_reports_lost_samples"
        says "comparison must report lost samples"];
    /// The guest's counter frequency (`counter_hz`) is ignored when converting ticks to time.
    CounterRateIsIgnored => ["carrick-d guest_counter_rate_is_honored"
        says "counter_hz must govern timestamps"];
    /// Two `tick` clauses with the same interval fire twice each per interval.
    TwoTicksFireTwice => ["carrick-d two_ticks_same_interval_fire_once_each"
        says "two tick clauses must fire once per interval"];
}
