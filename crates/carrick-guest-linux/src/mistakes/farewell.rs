//! What can go wrong in `farewell.rs` and per-thread robust lists, and who notices.
carrick_wire::mistakes! {
    /// A process with one thread ends, and clears its word, though nobody shares its memory. Another process may have that page.
    TheLastOneClearsItsNumber => [
        "carrick-ladder threads::only_a_shared_memory_hears_a_farewell" says "whose word a farewell clears",
        "carrick-ladder in_line::a_last_word_that_nobody_hears_waits_for_nothing"
            says "who is held, and where"];
    /// A thread ends, and its number stays where it was. Whoever joins it sleeps for ever.
    NobodyHearsOfAThreadsEnd => [
        "carrick-ladder threads::a_thread_has_what_its_maker_gives_it" says "how the first thread ended",
        "carrick-ladder threads::only_a_shared_memory_hears_a_farewell" says "whose word a farewell clears"];
    /// There is no memory for a thread's last word, and nobody hears of that. Whoever joins it sleeps for ever.
    AFarewellMayGoMissing => ["carrick-ladder threads::a_farewell_without_memory_ends_the_process"
        says "a child without memory is killed, and the first one hears so",
        "carrick-ladder execs::an_exec_without_memory_for_its_farewell"
        says "an execve by TheFirst finds no memory for its farewell, and the process is killed",
        "carrick-ladder execs::another_ones_exec_without_memory_for_its_farewell"
        says "an execve by Another finds no memory for its farewell, and the process is killed"];
    /// The word where a thread's number was is at a place where nothing is, and that ends the process.
    ABadPlaceEndsTheProcess => ["carrick-ladder execs::an_exec_with_a_bad_place_for_its_farewell"
        says "nothing is there, by TheFirst"];
    /// A thread's number is in shared memory that has become read-only. It stays there, and whoever sleeps there sleeps for ever.
    WhereNobodyWritesNobodyWakes => [
        "carrick-ladder threads::a_farewell_wakes_where_nobody_may_write" says "a sleeper where nobody may write",
        "carrick-ladder cases_that_run_already" says "set_tid_address-unwritable: not as on Linux"];
    /// A thread becomes another program, and whoever still has its old memory hears nothing of that.
    AnExecSaysNoFarewell => ["carrick-ladder execs::an_exec_says_farewell_to_whoever_has_the_memory"
        says "whose word it clears, by TheFirst"];
    /// A thread that isn't its process's first becomes another program, and its list is read before it has the process's number. So the
    /// wrong locks are marked.
    AFarewellUnderTheOldNumber => ["carrick-ladder robust::another_ones_exec_reads_its_list_under_the_new_name"
        says "whose locks are marked"];
    /// All threads of a process share one robust list head instead of each thread having its own.
    OneRobustListForAll => ["carrick-ladder robust::each_thread_has_its_own_robust_list"
        says "nobody has come to place"];
    /// A leaving thread clears its `set_tid_address` word before walking its robust list.
    TheWordFirst => ["carrick-ladder robust::a_robust_list_runs_before_clear_tid"
        says "robust list was marked before clear-tid"];
    /// A robust list wake uses a private key instead of a shared/non-private key.
    AFarewellWakePrivate => ["carrick-ladder robust::a_robust_list_marks_locks_and_wakes_a_sleeper"
        says "nobody has come to place"];
    /// Walking a robust list marks a lock owned by another thread as `FUTEX_OWNER_DIED`.
    AStrangersMutexDies => ["carrick-ladder robust::a_robust_list_marks_locks_and_wakes_a_sleeper"
        says "nobody has come to place"];
    /// Marking a lock `FUTEX_OWNER_DIED` drops `FUTEX_WAITERS` and fails to wake a sleeper.
    WaitersAreForgotten => ["carrick-ladder robust::a_robust_list_marks_locks_and_wakes_a_sleeper"
        says "nobody has come to place"];
    /// The `pending` entry of a robust list is never handled when a thread leaves.
    PendingIsForgotten => ["carrick-ladder robust::a_robust_list_marks_locks_and_wakes_a_sleeper"
        says "nobody has come to place"];
    /// A circular robust list is walked past the 2,048-entry limit.
    ALoopForEver => ["carrick-ladder robust::a_broken_or_looping_robust_list_ends"
        says "circular robust list stops at 2048 entries"];
    /// Running out of memory on one lock word stops the robust list walk instead of continuing to later locks.
    NoMemoryEndsTheWalk => ["carrick-ladder robust::a_robust_list_goes_on_without_memory"
        says "a child without memory is killed, and the first one hears so"];
    /// During `execve`, walking the robust list ends on a kill instead of staying through an
    /// in-progress `Space::change`.
    ExecveWalkEndsOnKill => ["carrick-ladder robust::an_execve_marks_its_lock_beside_a_vfork_child"
        says "execve beside vfork child marked the lock, by TheFirst",
        "carrick-ladder robust::a_kill_between_the_new_name_and_the_new_memory"
        says "execve beside vfork child marked the lock, by Another"];
    /// Reading `entry.next` before handling the entry's own lock word leaves the entry unmarked
    /// when `next` is unreadable.
    UnreadableNextSkipsEntry => ["carrick-ladder robust::an_entry_with_unreadable_next_marks_its_lock_and_stops"
        says "entry lock with unreadable next is marked FUTEX_OWNER_DIED"];
    /// A fault reading `entry.next` breaks out of the loop and still handles `pending` instead of
    /// stopping the walk immediately.
    UnreadableNextStillMarksPending => ["carrick-ladder robust::an_entry_with_unreadable_next_marks_its_lock_and_stops"
        says "pending lock after unreadable next stays unmarked"];
    /// Marking an entry's lock and waking its sleeper before reading `entry.next` lets the woken
    /// owner relink the entry into its own list so later locks of the dead thread stay unmarked.
    MarksEntryBeforeReadingNext => ["carrick-ladder robust::the_next_owner_relinks_the_entry"
        says "lock B was never marked: its waiter sleeps for ever"];
    /// Marking a dead owner's futex word `FUTEX_OWNER_DIED` after waking sleepers lets a waiter
    /// that just checked the word miss the wake and sleep forever.
    MarkAfterWake => [
        "carrick-ladder robust::the_mark_comes_before_the_wake" says "woken before the mark, it sleeps for ever",
        "carrick-kernel model::futexes::many::two_at_a_word_that_dies" says "a thread sleeps for ever",
        "carrick-kernel model::futexes::ships::two_at_a_word_that_dies" says "a thread sleeps for ever"];
    /// A leaving thread writes its clear-tid word on its user stack again after waking the joiner,
    /// overwriting whatever the joiner put on the reused stack page.
    AThreadTouchesItsStackAfterClearing => ["carrick-ladder threads::a_stack_goes_at_once"
        says "the leaving thread overwrote the reused stack page"];
}
