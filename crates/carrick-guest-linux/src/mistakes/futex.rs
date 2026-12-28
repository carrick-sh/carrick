//! What can go wrong in `futex.rs`, and who notices.
carrick_wire::mistakes! {
    /// A wait at a number is over at once. A C library just asks again, so a program does all that it should, and only keeps its CPU busy.
    AFutexNeverSleeps => ["carrick-ladder threads_sleep_until_a_mutex_is_free" says "have slept"];
    /// Whoever wakes some wakes one more.
    WakesOneTooMany => [
        "carrick-kernel model::futexes::many::a_wake_a_time_and_a_kill" says "one was to be woken",
        "carrick-kernel model::futexes::one::a_wake_a_time_and_a_kill" says "one was to be woken"];
    /// With more than one CPU, whoever wakes somebody is queued twice for nothing. There and back takes at most two turns there, and
    /// maybe none. It has two wakes, so this makes four.
    AWakeTakesTwoMore => ["carrick-ladder there_and_back_costs_exactly_this" says "in the machine's whole life, and"];
    /// A wake lets go of the lock after each sleeper, so a thread that sleeps again right away can be woken twice by one call.
    AWakeGoesOneByOne => [
        "carrick-kernel model::futexes::many::a_wake_never_wakes_the_same_thread_twice" says "woken",
        "carrick-kernel model::futexes::one::a_wake_never_wakes_the_same_thread_twice" says "woken"];
    /// `FUTEX_WAKE_OP` wakes at the two numbers in two separate holds, so a concurrent move between them can make both miss a sleeper.
    AWakeOpUsesTwoHolds => [
        "carrick-ladder between::a_wake_at_two_words_beside_a_move" says "a wake at two words misses who is moved between them",
        "carrick-kernel model::futexes::many::a_wake_at_two_beside_a_move" says "it slept before both calls",
        "carrick-kernel model::futexes::one::a_wake_at_two_beside_a_move" says "it slept before both calls"];
    /// A move doesn't wait for a gate's turn, so it can steal sleepers between portions of a wake.
    AMoveSkipsTheTurn => [
        "carrick-kernel model::futexes::many::a_wake_all_beside_a_move" says "all or none",
        "carrick-kernel model::futexes::one::a_wake_all_beside_a_move" says "all or none"];
    /// `FUTEX_WAKE_OP` doesn't wait for a gate's turn, so it can split sleepers beside a move.
    AWakeOpSkipsTheTurn => [
        "carrick-kernel model::futexes::many::a_wake_op_all_beside_a_move" says "all or none",
        "carrick-kernel model::futexes::one::a_wake_op_all_beside_a_move" says "all or none"];
    /// A killed waker stops between portions instead of finishing and releasing the turn.
    AKilledWakerStopsBetweenPortions => [
        "carrick-kernel model::futexes::many::a_killed_waker_finishes_and_passes_the_turn" says "killed waker still finishes all or none",
        "carrick-kernel model::futexes::one::a_killed_waker_finishes_and_passes_the_turn" says "killed waker still finishes all or none"];
    /// A move holds the turn of its first gate only and forgets the second gate's turn.
    AMoveSkipsTheSecondTurn => [
        "carrick-kernel model::futexes::many::a_move_holds_the_second_gates_turn" says "all or none there",
        "carrick-kernel model::futexes::one::a_move_holds_the_second_gates_turn" says "all or none there"];
    /// Two turns are taken in the order of the call instead of the gates' addresses, so opposite moves deadlock.
    ATurnPairTakesCallOrder => [
        "carrick-kernel model::futexes::many::two_turns_keep_one_order" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::two_turns_keep_one_order" says "a thread sleeps for ever"];
    /// An idle futex bucket says it isn't over even when nobody waits for a turn, so every new sleeper walks the whole queue.
    AnIdleFutexIsNeverOver => ["carrick-guest-linux futex::tests::an_idle_futex_is_over" says "an idle futex is over"];
    /// A wake finds fewer sleepers than it may wake. Those who come later don't sleep.
    AWakeLeavesItsMark => [
        "carrick-kernel model::futexes::many::a_wake_is_a_moment" says "were woken",
        "carrick-kernel model::futexes::one::a_wake_is_a_moment" says "were woken"];
    /// A sleeper looks at the number before it takes the lock. In between somebody changes it and wakes nobody, and then it sleeps for ever.
    LooksBeforeTheLock => [
        "carrick-kernel model::futexes::many::a_store_then_a_wake" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::a_store_then_a_wake" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::many::one_held_up_sees_the_change" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::one_held_up_sees_the_change" says "a thread sleeps for ever"];
    /// A store to a copied page skips flushing the sleeper's CPU translation before waking.
    AStoreToANewPageSkipsFlush => [
        "carrick-kernel model::futexes::many::a_store_to_a_new_page" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::a_store_to_a_new_page" says "a thread sleeps for ever"];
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
    /// Somebody is moved to another number, and its call comes back at once, though nobody has woken it.
    AMovedOneIsLetGo => ["carrick-ladder futexes::a_moved_sleeper_sleeps_on"
        says "a moved sleeper sleeps on until somebody wakes it"];
    /// A private wake reaches whoever sleeps at the same address, in any process of any container.
    APrivateKeyForgetsWhose => ["carrick-ladder another_container_ends_and_leaves_nothing"
        says "what is in use after a container beside another one, and before it, on 1 CPUs (waits, killed: false)"];
    /// Two processes run in one memory, and each sleeps at numbers of its own. So one never wakes the other.
    EachProcessHasItsOwnNumbers => [
        "carrick-ladder vfork::two_in_one_memory_wake_each_other" says "who is where after",
        "carrick-ladder vfork::two_in_one_memory_wake_each_other_without_the_flag" says "who is where after"];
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
    /// A key of a file's page or the kernel's page has no container.
    AFileKeyHasNoContainer => [
        "carrick-ladder futexes::a_file_key_has_its_container" says "container 2 woke nobody in container 1",
        "carrick-guest-linux futex::tests::a_kernel_page_key_has_its_container" says "a key of the kernel's page also has its container"];
    /// A wall-clock alert that arrives before a futex sleeper enters its queue is treated as a post-queue signal, skipping the number check on retry.
    WallAlertBeforeQueueSkipsLook => [
        "carrick-kernel model::futexes::many::a_wall_alert_before_queue_reads_the_number_again"
            says "a thread sleeps for ever",
        "carrick-kernel model::futexes::one::a_wall_alert_before_queue_reads_the_number_again"
            says "a thread sleeps for ever"];
    /// `FUTEX_WAKE` wakes a re-arming sleeper without incrementing its woken count.
    WakeDoesntCountRearmable => [
        "carrick-kernel model::futexes::many::a_wake_counts_a_rearming_sleeper"
            says "FUTEX_WAKE must count a rearming sleeper as woken",
        "carrick-kernel model::futexes::one::a_wake_counts_a_rearming_sleeper"
            says "FUTEX_WAKE must count a rearming sleeper as woken"];
}
