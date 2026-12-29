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
    /// The guest's counter frequency (`counter_hz`) is ignored when converting ticks to time.
    CounterRateIsIgnored => ["carrick-d guest_counter_rate_is_honored"
        says "counter_hz must govern timestamps"];
    /// Two `tick` clauses with the same interval fire twice each per interval.
    TwoTicksFireTwice => ["carrick-d two_ticks_same_interval_fire_once_each"
        says "two tick clauses must fire once per interval"];
    /// `caller` uses the raw return address instead of `Call::place()` (`addr - 1`).
    CallerIsOneByteOff => ["carrick-d caller_uses_call_place_not_return_addr"
        says "caller must use call place"];
    /// `lock:::waits` checks only the innermost frame instead of walking the whole stack via `carrick_look::waiters`.
    LockWaitsChecksOnlyInnermost => ["carrick-ladder lock_waiters_fires_on_all_69_insns_and_none_of_other_waits"
        says "all instructions of SpinLock::wait must fire lock:::waits"];
    /// Canonical naming drops the file path, collapsing functions with the same short name across files.
    SameShortNameCollapses => ["carrick-d same_short_name_in_two_files_stays_distinct"
        says "same short name in two files must stay distinct"];
    /// A symbol without DWARF lines is truncated at `<`, collapsing distinct generic methods.
    NameCutAtAngleBracket => ["carrick-d lineless_names_keep_generics_distinct"
        says "lineless generic symbols must stay distinct"];
    /// An idle CPU gets `arg0 = 0`, making `/arg0 == 0/` count idle CPUs as user programs.
    IdleHasZeroArg0 => ["carrick-d idle_arg0_is_unknown_not_zero"
        says "idle arg0 must not match 0"];
    /// A specific-rate probe (`profile-99`) is accepted even when `LooksFacts::asked_rate` is unknown.
    AssumedRateNotChecked => ["carrick-d missing_asked_rate_refuses_specific_rate_probe"
        says "missing asked_rate must refuse specific rate"];
    /// Losses occurring after the script exited are counted into the run's lost summary.
    LossesAfterExitCount => ["carrick-d losses_after_exit_are_not_counted"
        says "losses after exit must be excluded"];
}
