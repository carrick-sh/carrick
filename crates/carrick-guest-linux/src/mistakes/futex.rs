//! What can go wrong in `futex.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever wakes some wakes one more.
    WakesOneTooMany => [
        "carrick-kernel model::futexes::many::a_wake_a_time_and_a_kill" says "one was to be woken",
        "carrick-kernel model::futexes::one::a_wake_a_time_and_a_kill" says "one was to be woken"];
    /// A wake lets go of the lock after each sleeper, so a thread that sleeps again right away can be woken twice by one call.
    AWakeGoesOneByOne => [
        "carrick-kernel model::futexes::many::a_wake_never_wakes_the_same_thread_twice" says "woken",
        "carrick-kernel model::futexes::one::a_wake_never_wakes_the_same_thread_twice" says "woken"];
    /// A wake finds fewer sleepers than it may wake. Those who come later don't sleep.
    AWakeLeavesItsMark => [
        "carrick-kernel model::futexes::many::a_wake_is_a_moment" says "were woken",
        "carrick-kernel model::futexes::one::a_wake_is_a_moment" says "were woken"];
    /// A sleeper looks at the number before it takes the lock. In between somebody changes it and wakes nobody, and then it sleeps for ever.
    LooksBeforeTheLock => [
        "carrick-kernel model::futexes::many::a_store_then_a_wake" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::a_store_then_a_wake" says "a thread sleeps for ever"];
    /// Whoever moves sleepers compares the number before it takes the lock. So it also moves those who came after somebody had changed it.
    ComparesOutsideTheLock => [
        "carrick-kernel model::futexes::many::a_move_beside_a_store" says "it has moved one who came later",
        "carrick-kernel model::futexes::one::a_move_beside_a_store" says "it has moved one who came later"];
    /// Somebody has slept with some bits, and is moved. From then on any bit wakes it.
    AMovedOneLosesItsBits => [
        "carrick-kernel model::futexes::many::a_moved_one_is_woken_there" says "it has other bits",
        "carrick-kernel model::futexes::one::a_moved_one_is_woken_there" says "it has other bits"];
    /// A wait at a place where nobody can have a number sleeps for ever, and a wake there says that nobody sleeps. Linux says EFAULT.
    NobodyLooksForTheNumber => ["carrick-ladder cases_that_run_already" says "futex: not as on Linux"];
    /// Memory that two processes share is taken for each one's own. So one never wakes the other.
    SharedMemoryIsOnesOwn => ["carrick-ladder cases_that_run_already" says "sharedanonfutexfork: not as on Linux"];
    /// Somebody sleeps at zeros of its own that it can't write to. Linux says EFAULT.
    WhoCantWriteCanSleep => ["carrick-ladder cases_that_run_already" says "futex: not as on Linux"];
    /// A signal's handler has run, and a sleep with a time begins again. Linux says EINTR.
    ATimeBeginsAnew => ["carrick-ladder futexes::a_sleep_with_a_time_doesnt_begin_again" says "nobody has come to place 1"];
    /// A signal wakes a sleeper, and before answering EINTR the kernel reads the number again and says EAGAIN.
    ASignalReadsTheNumberAgain => ["carrick-ladder threads::a_signal_ends_a_sleep" says "what a sleeper hears of a signal"];
    /// `FUTEX_WAKE_OP` changes a number just as somebody else does, and one of the two changes is lost.
    ALostChangeCounts => ["carrick-guest-linux futex::tests::no_change_is_lost" says "somebody else was faster"];
    /// The number's page isn't in memory yet, and the program hears EFAULT.
    ARefusedLookIsAFault => ["carrick-ladder cases_that_run_already" says "futex: not as on Linux"];
    /// A key of a file's page has no container.
    AFileKeyHasNoContainer => ["carrick-ladder futexes::a_file_key_has_its_container" says "container 2 woke nobody in container 1"];
}
