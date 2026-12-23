//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A thread is ready and a CPU sleeps, and nobody tells it.
    QueueDoesntWake => ["carrick-ladder two_threads_pass_a_token" says "TODO"];
    /// A thread says that it sleeps while it still stands on its stack. Another CPU may run it then.
    ParksOnItsOwnStack => ["carrick-ladder two_threads_pass_a_token" says "a thread was queued before it was saved"];
    /// A thread that ends keeps its stack.
    StackNotGivenBack => ["carrick-ladder nothing_is_left_after_a_program" says "TODO"];
    /// An idle CPU sleeps, and doesn't know that somebody waits for a time.
    IdleForgetsTheAlarm => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu" says "TODO"];
    /// The crash record doesn't say which thread ran.
    PanicHasNoThread => ["carrick-ladder a_panic_is_recorded" says "TODO"];
    /// A load fails, and its process doesn't end.
    FailedLoadStaysOpen => ["carrick-ladder a_load_that_fails_ends_the_process" says "TODO"];
}
