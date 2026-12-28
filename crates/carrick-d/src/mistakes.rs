//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// An unknown word in a D script is silently skipped instead of refused before running.
    AnUnknownWordIsIgnored => ["carrick-d unknown_word_is_refused"
        says "unknown word must be refused"];
    /// Rows dropped at the aggregation table limit are hidden instead of counted and shown.
    ADropIsntShown => ["carrick-d table_limit_drops_are_counted_and_shown"
        says "dropped rows must be reported"];
    /// A clause predicate `/.../` is ignored and treated as always true.
    AConditionIsAlwaysTrue => ["carrick-d predicate_filters_events"
        says "predicate must filter out false events"];
}
