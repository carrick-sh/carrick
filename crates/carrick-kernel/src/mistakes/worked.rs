//! What can go wrong in `worked.rs`, and who notices.
carrick_wire::mistakes! {
    /// A slice is over, and the thread waits for its next one. It hears that it has worked all the time.
    TimeInTheQueueCounts => [
        "carrick-kernel worked::tests::whoever_waits_for_a_cpu_doesnt_work" says "after two turns, and a while in the queue",
        "carrick-ladder only_a_cpu_makes_time" says "how the parent ended"];
    /// A CPU looks at the clock, and waits for the lock while another one still runs the thread. Then it takes that one, and the time between
    /// counts for both turns.
    TwoCpusCountOneMoment => ["carrick-kernel worked::tests::a_turn_begins_after_the_one_before" says "from its first turn to its last one"];
    /// A thread is woken, and its process hears that it has worked while it slept.
    SleepCounts => [
        "carrick-kernel worked::tests::whoever_sleeps_doesnt_work" says "a thread that has slept once",
        "carrick-ladder a_sleep_makes_no_time" says "how the parent ended"];
    /// The kernel looks only at what each program had when it last came into the kernel. One that computes seems to do nothing.
    OnlyTrapsCount => ["carrick-kernel worked::tests::a_program_that_never_calls_has_worked" says "it computes"];
    /// A thread leaves its CPU, and its process never hears how long it had one.
    AStayIsForgotten => [
        "carrick-kernel worked::tests::a_process_has_what_its_threads_had" says "three have gone",
        "carrick-kernel model::worked::a_look_beside_two_that_leave" says "all that both have had"];
    /// The CPU that asks how long a process has worked is a little behind the one that asked last. So the process has worked for less now.
    TheSumGoesBack => ["carrick-kernel worked::tests::a_cpu_whose_clock_is_behind" says "the one that is behind asks after it"];
    /// Whoever asks what a process has worked looks at each CPU of the machine, and all others wait for the run queue meanwhile.
    EachCpuIsAsked => ["carrick-kernel worked::tests::whoever_asks_looks_only_where_it_runs" says "looks at the clock"];
    /// Two looks at a process, and the second one says that its program has worked less than the first one did.
    TheProgramsShareGoesBack => ["carrick-kernel worked::tests::neither_half_ever_goes_back" says "the program's half went back"];
    /// A thread is about to sleep, and what it waits for comes first. Its process hears that it has slept.
    NoSleepIsASleep => ["carrick-kernel worked::tests::whoever_didnt_sleep_isnt_counted" says "nobody has slept"];
    /// A thread's slice is over, and its process hears that it has slept.
    ALostCpuIsASleep => ["carrick-kernel worked::tests::each_switch_has_its_reason" says "one of each"];
    /// A thread that waits for another one to leave its CPU counts as if it had given way.
    AVisitIsNoWait => ["carrick-kernel sched::tests::a_visit_is_a_wait" says "a visitor waits for somebody"];
    /// The kernel brings a page that a program has touched, and forgets that once the thread leaves its CPU.
    AFaultIsLost => ["carrick-kernel worked::tests::a_fault_counts_before_its_thread_leaves_and_after" says "while it sleeps"];
    /// The kernel brings a page, and the thread doesn't hear of it.
    AFaultIsntCounted => ["carrick-ladder threads::a_touch_of_a_new_page_is_counted" says "how the parent ended"];
    /// A CPU refuses a write by an entry that isn't so any more, and the thread doesn't hear of that fault.
    AnOldEntryIsNoFault => ["carrick-ladder threads::a_fault_by_an_old_entry_is_counted" says "how the parent ended"];
    /// Somebody hears of a sleep that a thread is about to begin. That one goes on instead, and the next answer has one sleep less.
    TheCountGoesBack => ["carrick-kernel worked::tests::a_count_that_was_shown_stays" says "a count went back"];
    /// Two processes have had their memory one after the other. Together they have had as much as both.
    PeaksAreAddedUp => [
        "carrick-guest-linux family::tests::whom_a_parent_has_waited_for_counts" says "a child and its own",
        "carrick-ladder cases_that_run_already_a_m" says "getrusage-children: not as on Linux"];
    /// A thread asks how long another one of its process has worked, and then that one asks itself. It hears of less.
    AThreadsSumGoesBack => ["carrick-kernel worked::tests::a_threads_sum_stays_too" says "a thread's sum went back"];
    /// A process has said what it has used, and its last thread still runs. Its clock goes on, and goes back once that thread has left.
    AClockGoesOnAfterTheLastCount => [
        "carrick-kernel worked::tests::nothing_counts_after_the_last_count" says "while its last thread still runs",
        "carrick-ladder a_clock_never_goes_back_at_the_end" says "where the two are"];
    /// Two CPUs say at one moment how long a thread has worked. The one that is behind has the last word, and the next answer is less.
    TheLastAnswerCounts => ["carrick-kernel model::worked::two_answers_at_one_moment" says "the sum went back"];
    /// A program goes on, and its thread doesn't say so. All its time seems to be the kernel's.
    NobodySaysThatItGoesIn => ["carrick-ladder threads::a_programs_second_and_the_kernels" says "how the parent ended"];
    /// A program makes a call, and its thread doesn't say so. What the kernel does for it seems to be the program's own time.
    NobodySaysThatItComesOut => ["carrick-ladder threads::a_programs_second_and_the_kernels" says "how the parent ended"];
}
