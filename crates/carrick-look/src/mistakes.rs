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
    /// Of all who wait for one lock, only one is counted.
    EachWaiterIsTheFirst => ["carrick-look callers::tests::everybody_who_waits_is_added_up"
        says "who waits, and how many"];
    /// A stack that was cut above the wait counts as cut only. So somebody waits, and nobody hears of it.
    WhoeverIsCutWaitsForNothing => ["carrick-look callers::tests::everybody_who_waits_is_added_up"
        says "who waits, and how many"];
    /// Somebody waits for a lock while an interrupt waits for another one, and the first of the two is named.
    TheOuterWaitCounts => ["carrick-look callers::tests::everybody_who_waits_is_added_up"
        says "who waits, and how many"];
    /// Whoever sleeps at a gate seems to wait for a lock.
    AnyWaitIsForALock => ["carrick-look callers::tests::a_wait_at_a_gate_is_for_no_lock"
        says "it waits for no lock"];
    /// The scheduler itself is never named, but whoever called it.
    TheSchedulerNeverWantsALock => ["carrick-look callers::tests::the_scheduler_wants_locks_too"
        says "who wants it"];
    /// The kernel's file has no name for whoever wants the lock, and the next one seems to want it.
    WhoeverHasNoNameVanishes => ["carrick-look callers::tests::a_caller_without_a_name_is_unknown"
        says "who wants it"];
    /// Nobody could follow a CPU's stack to its beginning, and it is shown as if that were all of it.
    ACpusStackIsAlwaysWhole => ["carrick-look looker::tests::a_cut_stack_of_a_cpu_stays_cut"
        says "how its stack ended"];
    /// A CPU runs a program, and seems to have nothing to do.
    AProgramIsIdle => ["carrick-look looker::tests::a_cpu_that_runs_a_program_isnt_idle"
        says "what a CPU was doing"];
    /// Whatever type stands where the level should be is taken for one.
    AnyTypeIsALevel => ["carrick-look callers::tests::a_lock_is_known_by_its_types"
        says "nothing says it"];
    /// A look had no answer, or was never asked for, and nobody says so. Then every share is too large.
    WhatIsMissedVanishes => ["carrick-look looker::tests::whatever_is_missed_is_said"
        says "what was missed"];
    /// The list of threads changed under a look, and nobody says so. So whoever wasn't met seems not to be there.
    AChangedListIsWhole => ["carrick-look looker::tests::a_look_at_all_threads_says_what_it_missed"
        says "the list ended so: Changed"];
    /// A thread got a CPU while somebody read its stack. It is among neither those that were seen nor those that were missed.
    WhoeverMovedVanishes => ["carrick-look looker::tests::a_look_at_all_threads_says_what_it_missed"
        says "the list ended so: Whole"];
    /// Whoever takes the looks doesn't hear what was missed.
    WhatWasLostStaysBehind => ["carrick-look looker::tests::whoever_takes_the_looks_gets_what_was_missed_too"
        says "one was missed"];
    /// A CPU is shown with the thread of its neighbour.
    TheNextCpusThreadIsNamed => ["carrick-look looker::tests::each_cpu_has_its_own_thread"
        says "who runs where"];
}
