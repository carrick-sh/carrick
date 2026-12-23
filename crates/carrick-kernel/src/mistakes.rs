//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A thread is ready and a CPU sleeps, and nobody tells it. Only the runner can notice, by its limit.
    QueueDoesntWake => ["carrick-ladder two_threads_pass_a_token" says "on 2 CPUs: stuck: "];
    /// A CPU finds nothing to run and goes to sleep, though a thread has come meanwhile.
    SleepsBesideAThread => ["carrick-kernel sched::tests::no_cpu_sleeps_beside_a_thread"
        says "a CPU sleeps beside a thread"];
    /// A thread says that it sleeps while it still stands on its stack. Another CPU may run it then.
    ParksOnItsOwnStack => ["carrick-ladder two_threads_pass_a_token"
        says "a thread parks while it stands on its stack"];
    /// A thread that ends keeps its stack.
    StackNotGivenBack => ["carrick-ladder nothing_is_left_after_a_program"
        says "kernel stacks never came back"];
    /// An idle CPU sleeps, and doesn't know that somebody waits for a time.
    IdleForgetsTheAlarm => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu"
        says "every thread sleeps, and the row isn't over"];
    /// An idle CPU's alarm is set, and somebody there waits for an earlier time.
    KeepsTheLaterAlarm => ["carrick-ladder an_earlier_time_moves_the_alarm"
        says "an earlier time waited for the later alarm"];
    /// The clock has let an object go, and the CPU sleeps before it has told it.
    IdleSleepsOnErrands => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu"
        says "every thread sleeps, and the row isn't over"];
    /// An idle CPU keeps the last space that it had, and all its memory, though the process is long gone.
    IdleKeepsItsSpace => ["carrick-ladder an_idle_cpu_keeps_no_space" says "never came back"];
    /// The crash record doesn't say which thread ran.
    PanicHasNoThread => ["carrick-ladder a_panic_is_recorded" says "thread: 0, why: "];
    /// A load fails, and its process doesn't end.
    FailedLoadStaysOpen => ["carrick-ladder a_load_that_fails_ends_the_process"
        says "LEAVE: the last thread left a process that hadn't ended"];
}
