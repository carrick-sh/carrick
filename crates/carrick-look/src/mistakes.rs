//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// CPUs that were only asked at once are shown as if they had stood still together. So somebody seems to have a lock while another waits for it, and
    /// the two never met.
    EveryLookIsOneMoment => ["carrick-look looks::tests::only_cpus_that_stood_together_are_one_moment"
        says "what is shown as one moment"];
    /// Whoever asks what was lost by a moment hears of the whole run.
    WhatIsLostLaterCountsBefore => ["carrick-look looks::tests::looks_say_how_often_and_what_was_missed_by_then"
        says "what was lost by then"];
    /// Nobody says that a stack ended too early, so whoever waits there seems not to.
    ACutStackIsWhole => ["carrick-look callers::tests::whoever_counts_says_how_many_stacks_were_cut" says "stacks that were cut"];
    /// Whoever waits for a lock is left out, and the one above seems to want it.
    TheCallersCallerIsNamed => ["carrick-ladder at_the_cpus::whoever_waits_for_the_lock_has_a_name" says "who waits for it"];
}
