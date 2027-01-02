//! Faults that loom 0.7.3 had, and others that nobody would notice in a model that passes. Each can be
//! planted again, and these tests must notice.
#![allow(missing_docs)] // What the macro makes.
carrick_wire::mistakes! {
    /// Of all that threads did to an atomic, only the last access counts. 0.7.3 had this one.
    OneLastAccess => ["loom a_thread_that_reads_before_it_writes_hides_nobody"
        says "load, store: the model doesn't reach [["];
    /// A limit also counts the switches away from a thread that can't go on. 0.7.3 had this one.
    EverySwitchCounts => ["loom a_limit_does_not_count_a_switch_from_a_thread_that_waits"
        says "limit 0: the model doesn't reach [["];
    /// A thread that has just yielded isn't tried at an earlier point. 0.7.3 had this one.
    YieldStaysBehind => ["loom a_thread_that_has_yielded_can_still_come_before_a_later_step"
        says "yield, fetch_add: the model doesn't reach [["];
    /// With a limit, leaving a thread that gives way counts as a forced switch.
    GivingWayCounts => ["loom whoever_gives_way_may_go_on"
        says "limit 0: the model doesn't reach [["];
    /// A thread gives way while nobody else can go on. Once somebody can, nobody remembers.
    AnOfferIsForgotten => ["loom an_offer_stands_until_somebody_can_take_it"
        says "what the other one finds"];
    /// With a limit, nobody tries to run a thread until it has to wait for a lock.
    WaitingIsNoStep => ["loom a_thread_can_run_until_it_needs_a_lock_that_is_held"
        says "limit 1: the model doesn't reach [["];
    /// Whoever tries a lock comes after its unlock, and never before. 0.7.3 had this one.
    TryLockIgnoresUnlocks => ["loom whoever_only_tries_a_lock_can_fail"
        says "try_lock: the model doesn't reach [["];
    /// Whoever takes a lock blocks those who only try it. 0.7.3 had this one.
    WhoeverTriesIsBlocked => ["loom whoever_only_tries_a_lock_can_fail"
        says "try_lock: the model doesn't reach [["];
    /// Nobody asks whether looking for a message could come before it was sent. 0.7.3 had this one.
    LookingIsNoStep => ["loom whoever_only_looks_for_a_message_can_find_one_or_none"
        says "try_recv: only {"];
    /// A `compare_exchange` that fails can't see a value that a read-modify-write has taken, although it
    /// takes nothing itself. In 0.7.3 it saw only the newest.
    FailureSeesNoTakenValue => ["loom a_compare_exchange_that_fails_may_see_an_old_value"
        says "beside a fetch_add: the model doesn't reach [[0, 10, 1]]"];
    /// One that succeeds takes only the newest value. 0.7.3 had this one.
    ReadModifyWriteTakesTheNewest => ["loom a_read_modify_write_may_take_an_old_value"
        says "load, swap: the model doesn't reach [[0, 10, 1]]"];
    /// After a yield it may take an old value that its thread has seen before, again and again.
    SwapStaysBehind => ["loom a_spin_lock_with_swap_ends" says "Model leaves outcomes out"];
    /// One that isn't a release itself ends what a release before it began.
    ReadModifyWriteEndsARelease => ["loom a_read_modify_write_goes_on_with_a_release"
        says "it sees 2 without the message: {"];
    /// `with_mut` and `unsync_load` return the value that was stored last, even if it isn't the newest.
    /// 0.7.3 had this one.
    LastIsNewest => ["loom whoever_has_it_alone_finds_the_newest_value"
        says "it changes afterwards"];
    /// If nothing says which of two stores is newer, only the one that ran later is tried.
    TheLaterOneIsNewest => ["loom whoever_has_it_alone_finds_either_of_two"
        says "with_mut: false"];
    /// An acquire fence also takes over what was before a store that only another thread has read. 0.7.3
    /// had this one.
    FenceKnowsWhatOthersRead => ["loom an_acquire_fence_knows_only_what_its_thread_has_read"
        says "doesn't reach [0, 1, 20, 2], only {"];
    /// Another store may come between a value and the read-modify-write that took it. 0.7.3 had this one.
    StoreGetsLost => ["loom a_store_beside_a_read_modify_write_is_not_lost"
        says "store, fetch_add: the model doesn't reach [], and reaches [["];
    /// An old value goes, although a thread may still read it, and nobody says so. 0.7.3 had this one.
    ForgetsWithoutAWord => ["loom a_model_with_too_many_values_stops"
        says "test did not panic as expected"];
    /// Nothing can come just before a full fence. 0.7.3 had this one.
    FenceIsNoStep => ["loom a_fence_is_a_step" says "no fence came first: {"];
    /// An `unpark` ends whatever its thread waits for. 0.7.3 had this one.
    UnparkEndsAJoin => ["loom a_token_ends_a_park_and_nothing_else" says "assertion failed: state.notified"];
    /// Counting the owners of an `Arc` doesn't depend on who has let go of it.
    CountIgnoresDrops => ["loom a_count_can_come_before_or_after_a_drop" says "strong_count: only {"];
    /// Whoever counts the owners also learns what the others did before they let go. 0.7.3 had this one.
    CountAcquires => ["loom a_count_brings_nothing_with_it"
        says "nobody saw the race behind the count"];
    /// Nobody asks which of two lets go of an `Arc` last.
    DropsIgnoreDrops => ["loom either_of_two_can_be_the_last_to_drop"
        says "the last to drop is main: only {"];
    /// Nobody asks whether a notification could come before the wait.
    CondvarIsNoStep => ["loom a_notification_can_come_too_early" says "nobody missed the notification"];
    /// Whoever yields twice waits for the others.
    NoPatience => ["loom a_thread_may_yield_four_times_while_another_does_nothing"
        says "four yields: the model doesn't reach [[1, 0, 0, 1]]"];
    /// Nobody looks for an earlier point for a thread that has to wait for others.
    WhoeverWaitsIsOut => ["loom whoever_has_to_wait_is_still_in_the_search"
        says "it doesn't reach [0, 2, 0, 0, 12, 1], only {"];
    /// Two threads that spin take turns for ever.
    NobodyIsFair => ["loom acq_rel" says "Model exceeded maximum number of branches"];
    /// A step that no order has made before counts as one of the last order's. So nobody notes what the others have to do earlier.
    ANewStepIsTakenForAnOldOne => ["loom loads_and_stores_are_seen_in_the_usual_ways" says "the model doesn't reach [[1, 0, 1], [1, 1, 1]], and reaches []"];
    /// A store is known to come after another one, and nobody works out what that means for the values that were taken at once.
    NobodyAsksWhatFollows => ["loom a_store_beside_a_read_modify_write_is_not_lost" says "store, fetch_add: the model doesn't reach []"];
}
