//! What can go wrong in `futex.rs`, and who notices.
carrick_wire::mistakes! {
    /// A wait at a number is over at once. A C library just asks again, so a program does all that it should, and only keeps its CPU busy.
    AFutexNeverSleeps => ["carrick-ladder threads_sleep_until_a_mutex_is_free" says "have slept"];
    /// With more than one CPU, whoever wakes somebody is queued twice for nothing. There and back takes at most two turns there, and
    /// maybe none. It has two wakes, so this makes four.
    AWakeTakesTwoMore => ["carrick-ladder there_and_back_costs_exactly_this" says "in the machine's whole life, and"];
    /// A wait at a place where nobody can have a number sleeps for ever, and a wake there says that nobody sleeps. Linux says EFAULT.
    NobodyLooksForTheNumber => ["carrick-ladder cases_that_run_already_a_m" says "futex: not as on Linux"];
    /// Somebody is moved to another number, and its call comes back at once, though nobody has woken it.
    AMovedOneIsLetGo => ["carrick-ladder futexes::a_moved_sleeper_sleeps_on"
        says "a moved sleeper sleeps on until somebody wakes it",
        "carrick-ladder s5_ends_as_on_linux" says "a sleeper isn't moved"];
    /// A private wake reaches whoever sleeps at the same address, in any process of any container.
    APrivateKeyForgetsWhose => ["carrick-ladder another_container_ends_and_leaves_nothing"
        says "what is in use after a container beside another one, and before it, on 1 CPUs (waits, killed: false)"];
    /// Two processes run in one memory, and each sleeps at numbers of its own. So one never wakes the other.
    EachProcessHasItsOwnNumbers => [
        "carrick-ladder vfork::two_in_one_memory_wake_each_other" says "who is where after",
        "carrick-ladder vfork::two_in_one_memory_wake_each_other_without_the_flag" says "who is where after"];
    /// Memory that two processes share is taken for each one's own. So one never wakes the other.
    SharedMemoryIsOnesOwn => ["carrick-ladder cases_that_run_already_n_z" says "sharedanonfutexfork: not as on Linux"];
    /// Somebody sleeps at zeros of its own that it can't write to. Linux says EFAULT.
    WhoCantWriteCanSleep => ["carrick-ladder cases_that_run_already_a_m" says "futex: not as on Linux"];
    /// A signal's handler has run, and a sleep with a time begins again. Linux says EINTR.
    ATimeBeginsAnew => ["carrick-ladder futexes::a_sleep_with_a_time_doesnt_begin_again" says "nobody has come to place 1"];
    /// A signal wakes a sleeper, and before answering EINTR the kernel reads the number again and says EAGAIN.
    ASignalReadsTheNumberAgain => ["carrick-ladder threads::a_signal_ends_a_sleep" says "what a sleeper hears of a signal"];
    /// `FUTEX_WAKE_OP` changes a number just as somebody else does, and one of the two changes is lost.
    ALostChangeCounts => ["carrick-guest-linux futex::tests::no_change_is_lost" says "somebody else was faster"];
    /// The number's page isn't in memory yet, and the program hears EFAULT.
    ARefusedLookIsAFault => ["carrick-ladder cases_that_run_already_a_m" says "futex: not as on Linux"];
    /// The core's table asks Linux's bits whether a wake means a sleeper, and hears yes each time. So a wake reaches who waits for something else.
    TheTableForgetsTheBits => ["carrick-guest-linux futex::tests::the_table_asks_the_bits" says "they have no bit together"];
    /// A key of a file's page or the kernel's page has no container.
    AFileKeyHasNoContainer => [
        "carrick-ladder futexes::a_file_key_has_its_container" says "container 2 woke nobody in container 1",
        "carrick-guest-linux futex::tests::a_kernel_page_key_has_its_container" says "a key of the kernel's page also has its container"];
    /// A wall-clock alert that arrives before a futex sleeper enters its queue is treated as a post-queue signal, skipping the number check on retry.
    WallAlertBeforeQueueSkipsLook => [
        "carrick-guest-linux futexes::many::a_wall_alert_before_queue_reads_the_number_again"
            says "a thread sleeps for ever",
        "carrick-guest-linux futexes::ships::a_wall_alert_before_queue_reads_the_number_again"
            says "a thread sleeps for ever"];
}
