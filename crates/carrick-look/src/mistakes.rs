//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// CPUs that were only asked at once are shown as if they had stood still together. So somebody seems to have a lock while another waits for it, and
    /// the two never met.
    EveryLookIsOneMoment => ["carrick-look looks::tests::only_cpus_that_stood_together_are_one_moment"
        says "what is shown as one moment"];
    /// Whoever asks what was lost by a moment hears of the whole run.
    WhatIsLostLaterCountsBefore => ["carrick-look looks::tests::looks_say_how_often_and_what_was_missed_by_then"
        says "what was lost by then"];
    /// Something that was met in a list that had changed is shown as a sleeping thread, and may never have been a thread.
    WhoeverWasMetIsShown => ["carrick-look looker::tests::a_look_at_all_threads_says_what_it_missed"
        says "who was seen"];
    /// A thread has a CPU, and nobody says that it's there.
    WhoeverHasACpuVanishes => ["carrick-look looker::tests::a_look_at_all_threads_says_what_it_missed"
        says "who was seen"];
    /// A list that nobody can read is said to have changed, as if threads had come and gone.
    ABrokenListHasChanged => ["carrick-look looks::tests::each_end_of_the_list_has_its_own_reason"
        says "why some weren't met"];
    /// Nobody says that a stack ended too early, so whoever waits there seems not to.
    ACutStackIsWhole => ["carrick-look callers::tests::whoever_counts_says_how_many_stacks_were_cut" says "stacks that were cut"];
    /// Whoever waits for a lock is left out, and the one above seems to want it.
    TheCallersCallerIsNamed => ["carrick-ladder at_the_cpus::whoever_waits_for_the_lock_has_a_name" says "who waits for it"];
}
