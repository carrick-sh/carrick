//! What can go wrong in `futex.rs`, and who notices.
carrick_wire::mistakes! {
    /// Somebody wakes a number that all may have, and nobody looks whether it's there.
    NobodyLooksForTheNumber => ["carrick-ladder programs_from_the_manuals" says "futex_wake: not as on Linux"];
    /// Somebody wakes a number that only this process has, and it has to be there. The C library then ends a program for nothing.
    ItsOwnNumberIsRead => ["carrick-ladder programs_from_the_manuals" says "futex_wake: not as on Linux"];
    /// Somebody wakes one number, and whoever sleeps at any other hears it too.
    AWakeFindsAnybody => ["carrick-ladder threads::a_wake_finds_whom_it_means"
        says "whom a wake finds"];
    /// Somebody wants to wake one, and two go on.
    WakesOneTooMany => ["carrick-ladder threads::a_wake_finds_whom_it_means"
        says "whom a wake finds"];
    /// One side says that the number is this process's own, and the other doesn't. They find each other all the same.
    PrivateFindsAll => ["carrick-ladder threads::a_wake_finds_whom_it_means"
        says "whom a wake finds"];
    /// A signal has woken a sleeper, and it looks at the number once more. If that has changed, it hears EAGAIN, and not EINTR.
    ASignalReadsTheNumberAgain => ["carrick-ladder threads::a_signal_ends_a_sleep"
        says "what a sleeper hears of a signal"];
    /// The number isn't the one that the caller expects, and it hears that somebody has woken it.
    AnotherNumberIsAWake => ["carrick-ladder threads::a_sleeper_looks_at_the_number"
        says "how the parent ended"];
    /// Nobody has touched the page of a number yet, and whoever wants to sleep there hears that there is none.
    AnUnreadNumberIsNowhere => ["carrick-ladder threads::a_sleeper_looks_at_the_number"
        says "how the parent ended"];
    /// Whoever falls asleep looks at the number before it has the lock. Somebody changes it and wakes in between, and finds nobody.
    LooksBeforeTheLock => ["carrick-ladder threads::nobody_comes_between_the_look_and_the_sleep"
        says "a wake has missed the sleeper"];
    /// `FUTEX_WAIT_BITSET` without a time and with all bits set still answers ENOSYS, so glibc's join and condition variables abort.
    WaitBitsetIsUnwritten => ["carrick-ladder threads::a_wait_with_all_bits_sleeps_and_wakes"
        says "how the first thread ended"];
}
