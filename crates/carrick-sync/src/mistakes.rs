//! What can go wrong in this crate, and who notices. A test with `many` in its path has a lock for each
//! gate, and one with `ships` has the locks as the kernel has them.
carrick_wire::mistakes! {
    // Threads.
    /// The state is changed for a waiter that something else has already claimed.
    TakeBeforeClaim => [
        "carrick-sync model::threads::many::timeout"
            says "I4: a token was lost or made up",
        "carrick-sync model::threads::many::kill"
            says "I4: a token was lost or made up",
        "carrick-sync model::threads::many::futex_deadline"
            says "I9: the wake count is wrong",
        "carrick-sync model::threads::many::a_wake_that_is_over"
            says "I9: the wake counts don't add up"];
    /// Claimed under the lock, and handed its result after it.
    ///
    /// The token test needs no luck for this: whoever takes the token lets the other one go in its own wait, and there nobody hands over the
    /// result. Only a later change of the state does.
    ///
    /// Two rules see it. A state that knows its line still counts the one who has gone, so I14 speaks at the end of that hold. At any other
    /// gate the sleeper itself says I3. A storm goes through gates of both kinds, and only luck says which comes first (#5686). So each test
    /// here goes to one kind: the first program of `every_wait_may_take_a_while` says I3 on one CPU, before anything happens to it.
    GrantOutsideLock => [
        "carrick-sync model::threads::many::wake_one"
            says "I3: the result doesn't match the winner",
        "carrick-sync model::line::many::the_first_one_leaves"
            says "I14: a state is wrong about who waits for it",
        "carrick-ladder every_wait_may_take_a_while"
            says "I3: the result doesn't match the winner",
        "carrick-ladder a_token_between_two_cpus"
            says "I3: the result doesn't match the winner"];
    /// The timer doesn't ask whether something else has won.
    TimeoutAlwaysWins => [
        "carrick-sync model::threads::many::timeout" says "I3: the result doesn't match the winner",
        "carrick-kernel model::by_key::ships::a_time_ends_beside_a_move" says "a thread sleeps for ever"];
    RequeueMovesClaimed => ["carrick-sync model::threads::many::requeue_timed_out"
        says "I9: a waiter that had timed out was moved"];
    /// The look at the alerts and the arming are two steps.
    ArmChecksFirst => ["carrick-sync model::threads::many::kill"
        says "a thread sleeps for ever"];
    /// A kill between the look and the sleep is only noted.
    PostIgnoresArming => [
        "carrick-sync model::threads::many::kill"
            says "I7: going to sleep with an accepted alert posted",
        "carrick-sync model::threads::many::signal"
            says "I7: going to sleep with an accepted alert posted"];
    ParkRelaxed => [
        "carrick-sync model::threads::many::wake_one"
            says "Causality violation: Concurrent read and write accesses",
        "carrick-sync model::threads::many::timeout"
            says "Causality violation: Concurrent read and write accesses",
        "carrick-sync model::threads::many::kill"
            says "Causality violation: Concurrent read and write accesses"];
    ClaimRelaxed => ["carrick-sync model::threads::many::wake_one"
        says "Causality violation: Concurrent read and write accesses"];
    PostRelaxed => [
        "carrick-sync model::threads::many::kill"
            says "Causality violation: Concurrent read and write accesses",
        "carrick-sync model::threads::many::signal"
            says "Causality violation: Concurrent read and write accesses"];
    /// A post that doesn't carry what was done before it.
    PostWithoutRelease => [
        "carrick-sync model::threads::many::alert_carries"
            says "I13: the alert came without its news",
        "carrick-sync model::threads::ships::a_signal_beside_a_sleep"
            says "I13: the alert came without its news",
        "carrick-sync model::threads::ships::a_kill_beside_a_sleep"
            says "I13: the alert came without its news"];
    AttentionRelaxed => ["carrick-sync model::threads::many::attention_alone_carries"
        says "I13: the alert came without its news"];
    /// Parking overwrites a claim that came first. Then a second gate, an alert or the clock can win the same wait. So the storm sees any of
    /// several laws broken, whichever comes first (#5342), and each model always sees the same one.
    ParkStores => [
        "carrick-sync model::threads::many::wake_one"
            says "a thread sleeps for ever",
        "carrick-sync model::threads::many::timeout"
            says "I3: the result doesn't match the winner",
        "carrick-sync model::threads::many::kill"
            says "a thread sleeps for ever"];
    /// A test wants a wait to take a while. The gate knows that it needn't, and lets the thread go at once.
    NobodyQueuesLate => [
        "carrick-ladder every_wait_may_take_a_while"
            says "nobody has queued for what was there",
        "carrick-ladder every_wait_may_take_a_while_in_slice_4"
            says "nobody has queued for what was there",
        "carrick-ladder every_wait_may_take_a_while_since_slice_5"
            says "nobody has queued for what was there"];
    /// Two lock holds where there must be one. On real CPUs only luck shows it: if the host stops the CPU that is next in line, the lock
    /// is anybody's after a while (#4521), and nobody comes in between. The models always see it.
    CheckThenEnrol => [
        "carrick-sync model::threads::many::wake_one"
            says "I2: somebody waits for what is there",
        "carrick-sync model::threads::many::futex"
            says "a thread sleeps for ever"];
    /// Off the clock's queue under its lock, claimed after it.
    TimerClaimsLate => ["carrick-sync model::threads::many::next_wait"
        says "I3: timed out without a deadline"];
    /// The waiter leaves the clock of the CPU it is on now, not the one it joined.
    LeavesThisCpusClock => ["carrick-sync model::threads::many::clock_of_another_cpu"
        says "I6: a waiter left a queue that it wasn't in"];
    /// Somebody who sleeps for an hour at most is killed, and leaves without taking the time out of the clock.
    AKilledSleeperLeavesItsTime => ["carrick-ladder threads_leave_nothing::two_thousand_are_killed"
        says "I6: a waiter went away while it was in a queue"];
    /// A waiter that gives up doesn't let the next one go.
    LeaveWithoutLaw => ["carrick-sync model::threads::many::fifo_quits"
        says "I2: somebody waits for what is there"];
    /// `try_now` takes something without settling waiters it unblocked.
    TryNowWithoutLaw => ["carrick-sync model::threads::many::take_lets_somebody_go_try_now"
        says "I2: somebody waits for what is there"];
    /// `join` takes something without settling waiters it unblocked.
    JoinWithoutLaw => ["carrick-sync model::threads::many::take_lets_somebody_go_any"
        says "I2: somebody waits for what is there"];
    /// A pulse changes the state and changes it back, and nobody was let go in between.
    PulseWithoutLaw => ["carrick-sync model::threads::many::futex"
        says "I2: somebody waits for what is there"];
    /// Whoever was moved to where he could go at once still waits.
    TwoAreHeldWithoutLaw => [
        "carrick-sync model::threads::many::moved_to_a_ready_gate"
            says "I2: somebody waits for what is there",
        "carrick-sync model::threads::many::moved_within_a_ready_gate"
            says "I2: somebody waits for what is there"];
    /// Whoever stood where a walk goes on has left, and nobody has moved the walk on.
    AWalkGoesOnAtOneWhoLeft => [
        "carrick-sync gate::looks::a_walk_goes_on_where_it_stopped" says "it hasn't found the last one"];
    /// Each hold of a walk begins at the front again, and gets no further than the last one.
    EachHoldBeginsAtTheFront => [
        "carrick-sync gate::looks::a_walk_goes_on_where_it_stopped" says "a walk gets no further"];
    /// One hold looks at everybody.
    OneHoldLooksAtAll => [
        "carrick-sync gate::looks::a_walk_goes_on_where_it_stopped" says "one hold looks at",
        "carrick-ladder futexes::a_hold_looks_at_a_few_sleepers" says "one hold looks at"];
    /// Two walks share a hold, and each looks at as many as the hold may. So a wake at two keys holds everybody up twice as long.
    EachWalkHasItsOwnLooks => [
        "carrick-sync gate::looks::two_walks_share_what_a_hold_may_look_at" says "looks of the first hold"];
    /// A walk looks at whoever waits for the turn too, before it comes to the crowd.
    AWalkBeginsAtTheLine => [
        "carrick-sync gate::looks::two_walks_share_what_a_hold_may_look_at" says "a walk looks at the line"];
    /// Whoever waits for a turn stands behind the crowd. So nobody ever gives it the turn, because nobody looks there.
    TheLineIsBehindTheCrowd => [
        "carrick-sync gate::looks::nobody_looks_at_the_crowd" says "I2: somebody waits for what is there"];
    /// The wait of a sleeper is over already, and a wake for one is used up on it.
    AWakeCountsWhoHasGone => [
        "carrick-kernel model::by_key::many::a_wake_of_one_beside_a_time" says "a thread sleeps for ever",
        "carrick-kernel model::by_key::ships::a_wake_of_one_beside_a_time" says "a thread sleeps for ever"];
    /// A wake wakes a sleeper that is about to sleep on, and doesn't count it.
    WakeDoesntCountRearmable => [
        "carrick-kernel model::by_key::many::a_wake_counts_a_rearming_sleeper"
            says "a wake must count a rearming sleeper as woken",
        "carrick-kernel model::by_key::ships::a_wake_counts_a_rearming_sleeper"
            says "a wake must count a rearming sleeper as woken"];
    /// New waiters join at the front of the queue instead of the back.
    LifoQueue => [
        "carrick-sync model::threads::many::served_in_order" says "a thread sleeps for ever",
        "carrick-ladder a_second_change_waits_for_one_that_gives_way"
            says "the third one comes last",
        "carrick-sync gate::looks::futexes_do_as_a_list_does"
            says "and should be"];
    /// A FIFO gate skips a first waiter that isn't ready yet.
    FifoSkipsFirst => ["carrick-sync model::threads::many::first_in_line_is_served_first"
        says "I10: the second in line overtook the first"];
    /// `try_briefly` keeps retrying even after someone else has queued.
    TryBriefIgnoresQueue => ["carrick-sync model::locks::many::readers_behind_a_writer"
        says "try_briefly spun while a writer was queued"];
    /// `Ended::by` reports an attention alert before a kill.
    AttentionBeforeKill => ["carrick-sync model::threads::many::kill_comes_first"
        says "Err(Attention(Attention(Alerts(2))))"];
    /// `Word::alive` reads with `Relaxed` instead of `Acquire`.
    AliveRelaxed => ["carrick-sync model::threads::many::kill_seen_by_alive_carries"
        says "I13: the kill came without its news"];
    /// `Word::disarm` reads with `Relaxed` instead of `Acquire`.
    DisarmRelaxed => ["carrick-sync model::threads::many::alert_that_wakes_carries"
        says "I13: claimed while arming, without its news"];
    /// `Word::arm` returns alerts from a `Relaxed` load when it refuses a wait.
    ArmRefusesRelaxed => [
        "carrick-sync model::threads::many::refused_alert_carries"
            says "I13: the alert came without its news",
        "carrick-sync model::threads::many::refused_any_alert_carries"
            says "I13: the alert came without its news"];
    /// A clock says that there is an earlier time only if nobody waited there before.
    OnlyTheFirstTimeTells => [
        "carrick-sync model::objects::many::clock_says_that_there_is_an_earlier_time"
            says "which times are earlier than all others"];
    /// `Timers::tick` lets the clock move backwards.
    ClockGoesBack => ["carrick-sync model::objects::many::clock_never_goes_back"
        says "the clock went backwards"];
    PromptTakesKill => ["carrick-sync model::threads::many::prompt"
        says "I8: a prompt wait ended without its result"];
    /// After a requeue, unlinked under the old gate's lock.
    StaleHome => [
        "carrick-sync model::threads::many::requeue_deadline"
            says "Causality violation: Concurrent write accesses",
        "carrick-kernel model::by_key::many::a_time_ends_beside_a_move"
            says "I6: a waiter left a queue that it wasn't in"];
    /// Waiting on several, leaves only the gate that won.
    AnyStays => ["carrick-sync model::threads::many::any"
        says "I6: a waiter went away while it was in a queue"];
    /// A thread waits at its own gate and in a set, and a kill doesn't end that.
    ASetIsDeafToAKill => ["carrick-sync model::threads::many::own_gate_and_only_a_kill" says "a thread sleeps for ever",
        "carrick-sync model::threads::ships::own_gate_and_only_a_kill" says "a thread sleeps for ever"];
    /// Such a wait has a time, and nobody sets the alarm for it.
    ASetForgetsItsTime => ["carrick-sync model::threads::many::own_gate_and_only_a_time" says "a thread sleeps for ever",
        "carrick-sync model::threads::ships::own_gate_and_only_a_time" says "a thread sleeps for ever"];
    /// A watch has something as it joins, and the wait forgets that it has joined it.
    AReadyWatchIsntRemembered => ["carrick-sync model::threads::many::own_gate_beside_a_ready_watch"
        says "I6: a wait leaves a place that it doesn't have"];
    /// One watch is listed twice, and nobody looks whether the wait has it already.
    NobodyNoticesASecondListing => ["carrick-sync model::threads::stops::many::one_watch_twice"
        says "I6: a place joined two queues"];
    /// A watch forgets its old result before anybody looks whether the wait has it already. By then a grant may be writing there.
    ASecondListingForgetsTheFirst => ["carrick-sync model::threads::stops::many::one_watch_granted_and_listed_again"
        says "Causality violation: Concurrent"];
    /// The set is asked for each watch once more, to leave it.
    TheSetIsAskedAgain => ["carrick-sync model::threads::many::a_set_gives_another_watch"
        says "I6: a place leaves a queue that it never joined"];
    /// The word has the last place first, and the winner's number is counted as if the first came first.
    TheWinnerIsCountedFromTheFront => ["carrick-sync model::threads::many::any"
        says "assertion `left == right` failed"];
    /// A thread that waits for several lines up, and nobody hears that somebody waits for this.
    AWatchAsksNobody => ["carrick-sync model::threads::many::whoever_lines_up_among_several_is_heard"
        says "I2: somebody waits for what is there"];
    /// Waiting on several, a thread hears only of the first.
    OnlyTheFirstIsJoined => ["carrick-kernel model::pipes::many::one_thread_at_two_pipes"
        says "a thread sleeps for ever",
        "carrick-ladder poll_lists::a_poll_of_several_sleeps_until_one_comes" says "the last one's bytes come",
        "carrick-ladder poll_lists::a_poll_of_very_many_sleeps_until_one_comes" says "how it ended"];
    /// Waiting on many, a thread keeps its CPU until it has gone through all of them.
    ALongWaitKeepsItsCpu => ["carrick-sync model::threads::many::a_long_wait_gives_way"
        says "how often a long wait gives way"];
    /// `wait_any` lets an alert hide a ready gate.
    AnyRefusedBlind => ["carrick-sync model::threads::many::any_ready_and_signalled"
        says "a pending signal hid a ready descriptor"];
    /// Waiting on several, a kill is only noted.
    AnyIgnoresAKill => ["carrick-sync model::threads::many::any_killed"
        says "a thread sleeps for ever",
        "carrick-ladder poll_lists::whoever_polls_several_is_killed" says "a wait takes them in the order"];
    /// A thread waits in several places. The idle check goes by the last one that it looks at.
    TheLastPlaceDecides => ["carrick-sync model::threads::many::idle_check"
        says "nobody saw that a wake was lost"];
    /// Somebody ended a thread's wait and never queued it. The idle check takes it for one that runs.
    AClaimedThreadIsForgotten => ["carrick-sync model::threads::many::idle_check_finds_a_claimed_thread"
        says "nobody saw that a wake was lost"];
    /// A thread was told something that ends its wait, and sleeps on. The idle check takes it for any sleeper.
    AToldThreadIsForgotten => ["carrick-sync model::threads::many::idle_check_finds_a_told_thread"
        says "nobody saw that a wake was lost"];
    /// A wait is over, and its thread's word still names where it was. The next one would put its own places before those.
    OldPlacesStay => ["carrick-sync model::threads::many::idle_check"
        says "I6: a thread begins a wait, and still has a place of an earlier one"];
    /// A thread sleeps in several places, and the idle check looks only at one of them.
    OnePlaceIsNamed => ["carrick-sync model::threads::many::idle_check"
        says "it doesn't say what the thread waits for"];
    /// A `take` that lets an earlier waiter go isn't noticed.
    OnePass => [
        "carrick-sync model::threads::many::two_passes"
            says "I2: somebody waits for what is there",
        "carrick-sync model::objects::many::object_lets_an_earlier_waiter_go"
            says "I2: somebody waits for what is there"];
    /// A state says that nobody else can go, while somebody still can.
    OverTooSoon => [
        "carrick-sync model::threads::many::futex"
            says "I2: somebody waits for what is there",
        "carrick-sync model::threads::many::a_wake_that_is_over"
            says "I2: somebody waits for what is there"];
    /// A wake has found all that it wanted, and still looks at everybody else.
    OverIsNeverAsked => [
        "carrick-sync gate::looks::a_wake_of_one_looks_at_few" says "looks to wake 1",
        "carrick-sync gate::looks::nobody_looks_at_the_crowd" says "a hold that has no turn to give looks at the line"];
    /// A tick says that more are due, and the clock doesn't know it. The check of a queue lets somebody wait who is due only while there is a rest.
    ARestIsntNoted => ["carrick-sync gate::looks::a_few_that_are_due_go_at_once" says "I2: somebody waits for what is there"];
    /// A tick lets all go who are due, however many they are, in one hold.
    ATickHasNoLimit => ["carrick-sync gate::looks::many_that_are_due_go_in_portions"
        says "looks in one hold, with"];
    /// A timer whose time has come as it's set lets all others go too who are due.
    ATimerTakesTheRestAlong => ["carrick-sync gate::looks::many_that_are_due_go_in_portions"
        says "who goes as a due one comes"];
    /// The same for a thread that would sleep.
    ASleeperTakesTheRestAlong => ["carrick-sync gate::looks::many_that_are_due_go_in_portions"
        says "who goes as a due sleeper comes"];
    /// A sorted queue keeps scanning past the first non-ready waiter instead of stopping.
    SortedScansAll => [
        "carrick-sync gate::looks::a_sorted_queue_stops_at_the_first_not_ready"
            says "sorted settle scanned past the first non-ready waiter"];
    /// A sorted queue pushes waiters at the back instead of keeping them ordered by `cmp_want`.
    SortedInsertAtBack => [
        "carrick-kernel model::wall::many::out_of_order_versions_wake_in_order"
            says "I2: a sorted queue is out of order",
        "carrick-kernel model::wall::ships::out_of_order_versions_wake_in_order"
            says "I2: a sorted queue is out of order"];
    /// A newcomer doesn't look at the FIFO queue.
    Barge => [
        "carrick-sync model::threads::many::fifo_quits"
            says "I10: a newcomer overtook the first waiter",
        "carrick-sync model::locks::many::readers_behind_a_writer"
            says "a reader overtook a queued writer"];
    /// The next errand is looked up after this one has run.
    NextReadLate => [
        "carrick-sync model::threads::many::wake_all"
            says "a thread sleeps for ever",
        "carrick-sync model::objects::many::objects_in_a_row"
            says "O2: objects were never let go"];
    /// Nobody interrupts a thread in user mode.
    NoNudge => ["carrick-sync model::threads::many::user_mode"
        says "a thread sleeps for ever",
        "carrick-ladder tgkills::a_signal_for_a_busy_thread" says "the signal did not nudge the busy thread's CPU"];
    /// `nudge` reads the thread's CPU, and what it has told the thread isn't there yet.
    NudgeWithoutFence => ["carrick-sync model::threads::many::user_mode_on_its_first_turn"
        says "a thread sleeps for ever"];
    /// A thread comes to a CPU and looks at its word before anybody can know that it's there.
    MovesWithoutFence => [
        "carrick-sync model::threads::many::user_mode_on_another_cpu"
            says "a thread sleeps for ever",
        "carrick-sync model::threads::many::user_mode_on_its_first_turn"
            says "a thread sleeps for ever"];
    /// The thread runs before what it was queued for is there. A kernel's `queue`.
    QueueCarriesNothing => [
        "carrick-sync model::threads::many::kill"
            says "I1: a wait ended that nothing claimed",
        "carrick-sync model::threads::many::alert_carries"
            says "I1: a wait ended that nothing claimed",
        "carrick-sync model::threads::many::wake_all"
            says "Causality violation: Concurrent read and write accesses"];
    /// Opening the last lock doesn't queue the threads that were woken under it.
    WokenNeverQueued => ["carrick-sync model::locks::many::threads_queue_after_the_outer_lock"
        says "O7: a CPU went on with something left to do"];
    /// The clock's next deadline is that of the first in its queue, which came first.
    TickLooksAtOne => ["carrick-sync model::objects::many::clock_says_what_is_next"
        says "I2: a clock's queue is out of order"];
    /// A timer that belongs in the middle of the clock's queue is appended to the back.
    TimerMiddleToBack => ["carrick-sync model::objects::many::timers_in_any_order"
        says "I2: a clock's queue is out of order"];
    /// A timer goes ahead of those that were set earlier for the same moment.
    EqualTimerGoesFirst => [
        "carrick-sync model::objects::many::equal_timers_in_the_order_they_came"
            says "[5, 5, 5, 5]",
        "carrick-sync gate::looks::clocks_do_as_a_list_does"
            says "and should be"];
    /// Not in this crate: a personality that looks at its signals, and then clears the alert.
    LooksThenClears => ["carrick-sync model::threads::many::signal"
        says "a thread sleeps for ever"];
    // Locks.
    /// Whoever waits for a sleeping lock never gives up.
    MutexForgetsTheDeadline => ["carrick-sync model::locks::many::mutex_gives_up"
        says "a thread sleeps for ever"];
    /// Or can't be told anything there.
    MutexIsDeaf => ["carrick-sync model::locks::many::mutex_hears_a_signal"
        says "a thread sleeps for ever"];
    /// Somebody who needs two turns takes them as its caller names them.
    TurnsPairInCallOrder => [
        "carrick-sync model::locks::many::two_turns_cross"
            says "a thread sleeps for ever",
        "carrick-sync model::locks::ships::two_turns_cross"
            says "a thread sleeps for ever"];
    /// Somebody is killed who has one of two turns and waits for the other, and keeps the one.
    TheFirstTurnIsKept => [
        "carrick-sync model::locks::many::killed_at_the_second_turn"
            says "a thread sleeps for ever",
        "carrick-sync model::locks::many::the_second_turn_meets_a_kill"
            says "a thread sleeps for ever"];
    /// `RwMutex::read_or_write` upgrades to a writer in place while another reader still holds the lock.
    UpgradesWithTwoReaders => ["carrick-sync model::locks::many::rw_mutex_two_upgrades"
        says "Causality violation"];
    /// `RwMutex::read_or_write` forgets to release and wake waiters after an in-place upgrade.
    UpgradeForgetsToWake => ["carrick-sync model::locks::many::rw_mutex_upgrade_beside_writer"
        says "a thread sleeps for ever"];
    /// Fast-path read release ignores `PARKED` and fails to wake queued waiters.
    ReadReleaseIgnoresParked => ["carrick-sync model::locks::many::rw_mutex"
        says "a thread sleeps for ever"];
    /// Fast-path write release stores 0 instead of CAS, losing `PARKED`.
    FastWriteReleaseClearsParked => ["carrick-sync model::locks::many::rw_mutex_write_release_vs_parked"
        says "Causality violation"];
    /// Slow path checks readiness before setting `PARKED`, opening a lost-wakeup race.
    SlowPathChecksBeforeSettingParked => ["carrick-sync model::locks::many::rw_mutex"
        says "a thread sleeps for ever"];
    /// Fast-path read ignores `PARKED`, letting a reader enter while a writer is queued/entering.
    FastReadIgnoresParked => ["carrick-sync model::locks::many::rw_mutex"
        says "Causality violation"];
    /// Slow-path grant loads and stores `RwWord` instead of an atomic RMW, losing a concurrent fast reader leave.
    GrantLoadsAndStores => ["carrick-sync model::locks::many::rw_mutex_readers_granted_beside_fast_leave"
        says "the word at the end"];
    /// Slow-path `ready` and `take` use `Relaxed` instead of `Acquire`/`AcqRel` on `RwWord`.
    ReadyReadsRelaxed => ["carrick-sync model::locks::many::rw_mutex_try_write_beside_reader"
        says "Causality violation"];
    /// Fast-path read release uses `Relaxed` instead of `Release`.
    ReadReleaseRelaxed => ["carrick-sync model::locks::many::rw_mutex"
        says "Causality violation"];
    /// Non-sole upgrade gives up its read without settling waiters.
    UpgradeGivesUpBlind => ["carrick-sync model::locks::many::rw_mutex_upgrade_beside_reader_and_writer"
        says "I2: somebody waits for what is there"];
    /// Slow-path `leave_hold` clears `PARKED` while waiters remain in the queue.
    ParkedClearedWithWaiters => ["carrick-sync model::locks::many::rw_mutex"
        says "a thread sleeps for ever"];
    /// Slow-path `leave_hold` never clears `PARKED` when the queue becomes empty.
    ParkedNeverCleared => ["carrick-sync model::locks::many::rw_mutex"
        says "the word at the end"];
    /// Gate hold looks and takes without setting `PARKED` first.
    HoldLooksWithoutParked => ["carrick-sync model::locks::many::rw_mutex_try_write_beside_reader"
        says "Causality violation"];
    /// Upgrade checks sole-reader status without `PARKED` set.
    UpgradeLooksWithoutParked => ["carrick-sync model::locks::many::rw_mutex_upgrade_beside_reader"
        says "Causality violation"];
    /// `PARKED` is cleared before the last queued waiter is granted.
    ParkedClearedBeforeLastGrant => ["carrick-sync model::locks::many::rw_mutex_late_beside_fast_writer"
        says "Causality violation"];
    /// A `Goes::Late` waiter queues without keeping `PARKED` set.
    LateForgetsParked => ["carrick-sync model::locks::many::rw_mutex_late_beside_fast_writer"
        says "fast writer overtook late reader"];
    /// Writer's slow release clears `WRITER` without calling `settle`.
    WriterSlowReleaseForgetsSettle => ["carrick-sync model::locks::many::rw_mutex_write_release_vs_parked"
        says "I2: somebody waits for what is there"];
    /// `RwMutex` fast paths skip `Platform::fast_path_check` for the debug idle `Checker`.
    FastPathSkipsChecker => ["carrick-sync model::locks::many::rw_mutex_fast_path_checks_checker"
        says "fast path did not call fast_path_check"];
    /// Whoever waits for a sleeping lock can't be killed there.
    MutexHidesAKill => [
        "carrick-sync model::locks::many::mutex_killed_while_it_is_held"
            says "a thread sleeps for ever",
        "carrick-ladder a_kill_ends_the_wait_for_a_new_right"
            says "a write waited for all of a change, and had been killed",
        "carrick-ladder a_kill_ends_the_wait_for_a_fork"
            says "a write waited for all of a fork, and had been killed"];
    UnlockRelaxed => ["carrick-sync model::locks::many::spinlock"
        says "Causality violation: Concurrent write accesses"];
    /// Whoever finds a lock left to somebody else takes it.
    NobodyHoldsBack => ["carrick-sync whoever_waits_goes_first"
        says "somebody new has gone first"];
    /// Whoever is in line doesn't say its number.
    NobodySaysANumber => ["carrick-sync whoever_waits_goes_first"
        says "somebody new has gone first"];
    /// Of those in line, the first to see the lock left takes it.
    AnybodyInLineGoesFirst => ["carrick-sync whoever_has_waited_longest_goes_first"
        says "whoever came later has gone first"];
    /// Whoever is next leaves the lock to somebody who isn't there. So each time it costs 50 looks, and then the
    /// first to see it takes it.
    WhoeverIsNextHoldsBack => ["carrick-sync the_line_keeps_its_order"
        says "it's next, and holds back"];
    /// Whoever is in line takes a new number at each look. So whoever has waited longest isn't first any more.
    ANewNumberAtEachLook => ["carrick-sync the_line_keeps_its_order"
        says "a higher number has stayed there"];
    /// Whoever has a lower number than the one at the lock doesn't say it. So whoever is quicker to speak goes first.
    AHigherNumberStays => ["carrick-sync the_line_keeps_its_order"
        says "a higher number has stayed there"];
    /// Looks at a lock that was left count for the next time that it's left.
    LooksFromBeforeCount => ["carrick-sync the_line_keeps_its_order"
        says "it has counted looks from before"];
    /// Whoever has seen the lock open, and was too late, doesn't get in line.
    InLineOnlyIfItIsHeld => ["carrick-sync whoever_is_too_late_gets_in_line"
        says "too late each time, and it never gets in line"];
    /// Somebody takes back what others have said, and they never say it again.
    SaysItOnlyOnce => ["carrick-sync whoever_still_waits_says_it_again"
        says "it hasn't said its number again"];
    /// Somebody new finds the lock open, and takes back the number of one who waits.
    TakesBackAnothersNumber => ["carrick-sync somebody_new_leaves_the_number_there"
        says "the number is gone"];
    /// Whoever was in line leaves its number there. So the lock waits for somebody who has gone.
    NobodyTakesANumberBack => [
        "carrick-sync model::locks::many::spinlock"
            says "a number is left behind",
        "carrick-sync a_stopped_cpu_holds_nobody_up_twice"
            says "left: [50, 50, 50]"];
    /// Whoever has opened the lock still does something with it. By then it may be gone.
    TouchesAnOpenLock => ["carrick-sync whoever_is_too_late_gets_in_line"
        says "it touches a lock that it has opened"];
    /// The word that those in line write lies on the cache line that all others look at.
    NextLiesBesideTheState => [
        "carrick-sync the_words_of_a_busy_lock_lie_apart" says "a word shares its line",
        "carrick-ladder sysinfo_counts_threads_not_processes"
            says "LOCK: a word of the kernel's one lock shares its line"];
    /// The word that is written each time somebody gets the lock is on the line that all others look at.
    TakenLiesBesideTheState => ["carrick-sync the_words_of_a_busy_lock_lie_apart" says "a word shares its line"];
    /// It is on the line that those in line write to.
    TakenLiesBesideNext => ["carrick-sync the_words_of_a_busy_lock_lie_apart" says "a word shares its line"];
    /// The words are far enough from each other, and nobody looks whether the lock begins with a line.
    ALockMayBeginAnywhere => ["carrick-sync a_lock_that_begins_anywhere_has_no_lines" says "its neighbour is on its line"];
    /// A requeue whose two words share a gate.
    LocksOneGateTwice => ["carrick-sync model::threads::many::requeue_same_gate"
        says "a thread sleeps for ever"];
    /// Two locks of one level taken in call order instead of address order.
    LocksPairInCallOrder => [
        "carrick-sync model::threads::many::requeues_cross"
            says "a thread sleeps for ever",
        "carrick-sync model::threads::many::requeues_cross_reversed"
            says "a thread sleeps for ever",
        "carrick-sync model::threads::ships::requeues_cross"
            says "a thread sleeps for ever",
        "carrick-sync model::threads::ships::requeues_cross_reversed"
            says "a thread sleeps for ever"];
    /// Whoever has an object's lock waits for the kernel's, and whoever has that waits for the object's. The type refuses it.
    TheKernelsLockAfterAnObjects => ["carrick-sync model::locks::ships::an_object_inside_another_lock"
        says "a thread sleeps for ever"];
    /// Whoever has an object's lock says that it has the kernel's too, and doesn't take it. The type refuses this one as well.
    AnObjectsTokenIsTheKernels => ["carrick-sync model::locks::ships::an_object_inside_another_lock"
        says "Causality violation: Concurrent write accesses"];
    /// Whoever has the kernel's lock believes that it has every object's too, as it was while there was only one lock.
    ALockHeldIsEveryLock => [
        "carrick-sync model::locks::ships::an_object_inside_another_lock"
            says "Causality violation: Concurrent write accesses",
        "carrick-sync model::threads::ships::post_and_grant_under_outer"
            says "Causality violation: Concurrent write accesses"];
    /// Taking a second spinlock when both are the one lock.
    LocksTheOneLockTwice => [
        "carrick-sync model::locks::ships::a_level_inside_another"
            says "a thread sleeps for ever"];
    /// Whoever holds a gate is told that somebody stands in line there, and it's only itself.
    AHolderIsALine => ["carrick-sync a_line_is_at_its_own_gate"
        says "it stands in line at the other gate"];
    /// In the models: the one lock is made by the first CPU that wants it, so all others see what that one did before.
    TheFirstCpuMakesTheLock => ["carrick-sync model::locks::stops::ships::written_before_the_first_hold"
        says "it didn't stop"];
    /// In the models: a pause is a `yield_now`. So loom never tries what happens if another CPU stands still while this one goes from part to part.
    APauseWantsAStep => ["carrick-sync model::rest::stops::many::another_cpu_stands_still_from_part_to_part"
            says "it didn't stop",
        "carrick-sync model::rest::stops::ships::another_cpu_stands_still_from_part_to_part"
            says "it didn't stop"];
    /// The same, but a pause does nothing at all. Every model that has a limit on forced switches tries fewer orders then, and no healthy one says so.
    APauseDoesNothing => ["carrick-sync model::rest::free::many::another_cpu_comes_after_the_first_part"
            says "it didn't stop",
        "carrick-sync model::rest::free::ships::another_cpu_comes_after_the_first_part"
            says "it didn't stop",
        "carrick-sync model::rest::free::many::another_cpu_comes_after_the_second_part"
            says "it didn't stop",
        "carrick-sync model::rest::free::ships::another_cpu_comes_after_the_second_part"
            says "it didn't stop"];
    // Objects.
    SettleSkipsAnObject => ["carrick-sync model::objects::many::object_granted_once"
        says "I2: somebody waits for what is there"];
    /// A grant links the errand though it is on a list already.
    ObjectLinkedTwice => [
        "carrick-sync model::objects::many::object_withdrawn_from_another_cpus_list"
            says "O3: an errand ran that wasn't listed",
        "carrick-sync model::objects::many::object_on_three_cpus"
            says "O3: an errand ran that wasn't listed"];
    /// `withdraw` returns the result, and `granted` gets it too.
    ObjectRunsTwice => ["carrick-sync model::objects::many::object_withdrawn_while_granted"
        says "O1: a result was handed over twice"];
    /// `withdraw` says there was no result, and drops it.
    ResultDropped => [
        "carrick-sync model::objects::many::object_withdrawn_while_granted"
            says "O1: a token was lost or made up",
        "carrick-sync many_locks"
            says "I4: tokens: ",
        "carrick-sync the_locks_that_ship"
            says "I4: tokens: "];
    /// The node keeps nobody alive.
    NodeTakesNoCount => ["carrick-sync model::objects::many::object_kept_alive_while_enrolled"
        says "O2: an object went away while its node was in use"];
    /// `withdraw` gives the count back while the errand is on a list.
    WithdrawFreesALinkedNode => ["carrick-sync model::objects::many::object_withdrawn_and_dropped"
        says "a lock was used after it went away"];
    CountNeverGivenBack => [
        "carrick-sync model::objects::many::object_granted_once"
            says "O2: objects were never let go",
        "carrick-sync many_locks"
            says "O2: readers: "];
    /// An errand that was left behind gives back the count of the new wait.
    ErrandTakesTheNewCount => ["carrick-sync model::objects::many::object_withdrawn_from_another_cpus_list"
        says "O1: a node was granted that didn't wait"];
    /// The errand takes the lock of a gate that may have gone.
    AnErrandFollowsItsGate => ["carrick-sync model::objects::many::gate_dropped_after_the_grant"
        says "a lock was used after it went away"];
    /// The idle check looks for the gate where the node joined it. It may have moved since.
    ACheckFollowsItsGate => ["carrick-sync model::objects::stops::many::gate_moved_with_a_node_in_it"
        says "a lock was used after it went away"];
    /// Skips the address-match rule (the queue moves with its gate, so the queue check alone
    /// would still be memory-safe).
    SkipsHomeCheck => [
        "carrick-sync model::objects::stops::many::gate_moved_with_a_node_in_it"
            says "it didn't stop",
        "carrick-sync model::objects::stops::many::gate_moved_and_then_withdrawn_from"
            says "it didn't stop"];
    /// Trusts the node's saved gate address without looking for it in this gate's queue.
    SkipsQueueCheck => [
        "carrick-sync model::objects::stops::many::gate_replaced_with_a_node_in_it"
            says "it didn't stop",
        "carrick-sync model::objects::stops::many::gate_replaced_and_checked"
            says "it didn't stop"];
    /// The first one of a queue leaves, and the next one doesn't hear which queue this is. So nobody finds the objects behind it.
    TheFirstTakesTheNumberAlong => ["carrick-sync gate::looks::whoever_leaves_looks_at_one" says "O4: a node isn't in this gate's queue"];
    /// Whoever leaves is looked for from the front of its queue, however many stand before it.
    WhoeverLeavesIsLookedFor => ["carrick-sync gate::looks::whoever_leaves_looks_at_one" says "how many left, and looks for one"];
    /// An object that joins a gate that is ready for it isn't noticed.
    ObjectNobodyChecks => ["carrick-sync model::objects::many::object_enrols_as_it_becomes_ready"
        says "I2: somebody waits for what is there"];
    /// The state is looked at in one hold, and the node joins in the next.
    ObjectChecksThenEnrols => ["carrick-sync model::objects::many::object_enrols_as_it_becomes_ready"
        says "I2: somebody waits for what is there"];
    /// The errand resets its node after `granted`, which may have enrolled it again.
    ClearsAfterGranted => ["carrick-sync model::objects::many::object_enrols_again_from_granted"
        says "O1: a node was granted that didn't wait"];
    /// One round of the drain list, without what the errands added.
    DrainsOnce => ["carrick-sync model::objects::many::object_before_idle"
        says "O7: a CPU went on with something left to do"];
    /// A CPU has said nothing yet of what comes at the end of its list. Nobody notices, because no errand is left.
    OnlyErrandsAreOnTheWay => ["carrick-sync a_list_is_over_once_its_end_has_come" says "its end has yet to come"];
    /// Whoever wants to know when the list is empty hears it before the first errand has run.
    TheEndComesFirst => ["carrick-ladder a_touch_waits_for_an_unmap"
        says "no memory, and some was on its way back"];
    /// Not in this crate: a timer that was set again takes a late call for the new time.
    TrustsALateCall => ["carrick-sync model::objects::many::object_timer_set_again_as_it_fires"
        says "it fired at 5 for 9"];
    /// Whoever sets a timer knows only of its own clock, and the timer still stands at another one.
    ATimerIsSetWhereItStands => ["carrick-sync model::objects::many::object_timer_moves_to_another_clock"
        says "O2: a node was enrolled twice"];
    /// Whoever stops a timer looks for it at its own CPU's clock.
    ATimerLeavesThisCpusClock => ["carrick-sync model::objects::many::object_timer_moves_to_another_clock"
        says "O4: a node waits at another address than this gate's"];
    /// It reads a counter itself. So the call for its old time tells of the new one, which nobody has noted.
    ATimerLooksForItself => ["carrick-sync model::objects::many::object_timer_set_again_as_its_counter_goes_on"
        says "a timer says that its time is over, and nobody has noted it"];
    ATimerSaysNothing => ["carrick-sync model::objects::many::object_timer_set_again_as_it_fires"
        says "a timer says that its time is over, and nobody has noted it"];
    ATimerNotesTooLate => ["carrick-sync model::objects::many::object_timer_set_again_as_it_fires"
        says "a timer says that its time is over, and nobody has noted it"];
    /// `settle` unlinks a `wait_with_rearm` waiter whose word was claimed by an alert without leaving a result.
    WakeSkipsRearmable => [
        "carrick-kernel model::by_key::many::a_wake_counts_a_rearming_sleeper"
            says "I3: a re-arming waiter left its queue without a result",
        "carrick-kernel model::by_key::ships::a_wake_counts_a_rearming_sleeper"
            says "I3: a re-arming waiter left its queue without a result"];
    /// `shift` unlinks a `wait_with_rearm` waiter whose word was claimed by an alert without moving it or leaving a result.
    RequeueSkipsRearmable => [
        "carrick-kernel model::by_key::many::a_requeue_moves_a_rearming_sleeper"
            says "I3: a re-arming waiter left its queue without a result",
        "carrick-kernel model::by_key::ships::a_requeue_moves_a_rearming_sleeper"
            says "I3: a re-arming waiter left its queue without a result"];
    // Moments that have come.
    /// A wait is over, and only its thread knows. Neither its own page nor that of another thread, whom it tells, is as late.
    WhoTimesOutSaysNothing => [
        "carrick-kernel model::clock_page::ships::a_sleep_ends_at_a_cpu_that_is_behind"
            says "the page is older than the end of a sleep",
        "carrick-sync model::line::many::a_time_is_up_in_line_beside_a_frame"
            says "its time is up, and nobody has noted that",
        "carrick-kernel model::clock_page::ships::a_sleep_is_over_before_it_begins"
            says "the page is older than the end of a sleep",
        "carrick-kernel model::clock_page::ships::who_has_slept_tells_another"
            says "the page is older than what another thread has told",
        "carrick-kernel model::clock_page::ships::a_wake_beside_the_end_of_its_time"
            says "the page is older than the end of a sleep",
        "carrick-kernel model::clock_page::ships::a_sleep_that_was_prolonged_ends"
            says "the page is older than the end of a sleep",
        "carrick-ladder clock::a_sleep_is_over_in_the_page"
            says "the sleep is shorter by the page"];

    /// Whoever notes a moment last wins, also if somebody has heard of a later one by then.
    AnEarlierMomentWins => [
        "carrick-kernel model::clock_page::ships::two_hear_of_moments_in_any_order"
            says "the page is older than the end of a sleep"];
    EachProcessBeginsAnew => [
        "carrick-kernel model::clock_page::ships::another_process_begins_beside_a_sleep"
            says "the page is older than the end of a sleep"];

    // A state that knows who waits for it, and the one place beside a queue.
    /// Whoever is killed in line goes, and the state never hears of it.
    WhoLeavesSaysNothing => [
        "carrick-sync model::line::many::the_first_one_leaves"
            says "I14: a state is wrong about who waits for it",
        "carrick-sync model::line::many::the_last_one_leaves"
            says "I14: a state is wrong about who waits for it"];
    /// The first in line is killed, and hasn't left yet. The picker goes for it, although it wants nothing any more.
    AKilledFirstOneCounts => ["carrick-sync model::line::many::nobody_is_picked_for_one_who_is_killed"
        says "it picks, and nobody wants anything"];
    /// Everybody who goes counts as the first. So the one who is still the first notes anew what it waits for, and waits longer each time.
    EachOneLeavesAsTheFirst => ["carrick-sync model::line::many::one_in_the_middle_leaves"
        says "the next one goes by what another has noted"];
    OnlyTheFirstSaysThatItLeaves => [
        "carrick-sync model::line::many::one_in_the_middle_leaves"
            says "I14: a state is wrong about who waits for it",
        "carrick-sync model::line::many::one_at_the_end_leaves"
            says "I14: a state is wrong about who waits for it"];
    /// It has said that it comes. Then it's killed already, so it never waits, and doesn't take that back.
    WhoIsRefusedNeverLeaves => ["carrick-sync model::line::many::whoever_is_killed_already_doesnt_wait"
        says "I14: a state is wrong about who waits for it"];
    /// A frame comes for one who has just been killed. The next one gets it, and the state never hears that the first has gone.
    ADeadOneIsSkippedInSilence => [
        "carrick-sync model::line::many::a_frame_beside_a_kill"
            says "I14: a state is wrong about who waits for it",
        "carrick-sync model::line::many::a_time_is_up_in_line_beside_a_frame"
            says "I14: a state is wrong about who waits for it"];
    /// The first one is killed, and a frame comes before it has left. The next one goes by what the dead one had noted.
    WhoIsPassedOverStoodBehind => ["carrick-sync model::line::many::whoever_is_passed_over_was_the_first"
        says "the next one goes by what another has noted"];
    /// Killed threads come and are refused. Each time, the first one in line notes anew what it waits for, and waits longer.
    WhoIsRefusedWasTheFirst => ["carrick-sync model::line::many::whoever_is_refused_stood_behind"
        says "the first one waits longer because of another"];
    /// Whoever is beside the queue brings a frame, and the first in line sleeps on.
    NobodyIsAskedAfterThePlaceBeside => ["carrick-sync model::line::many::what_is_done_beside_lets_the_line_go"
        says "I2: somebody waits for what is there"];
    /// The last one leaves the queue, and whoever waits beside it for that sleeps on.
    NobodyIsAskedAfterTheLast => ["carrick-sync model::line::many::the_last_one_leaves"
        says "I2: the one beside the queue waits for what is there"];
    WhoIsBesideIsForgotten => ["carrick-sync model::line::many::whoever_is_beside_is_asked_last"
        says "I2: the one beside the queue waits for what is there"];
    WhoIsBesideComesFirst => ["carrick-sync model::line::many::whoever_is_beside_is_asked_last"
        says "whoever is beside the queue went before the first in line"];
    /// The second one takes the place of the first, who sleeps for ever.
    ASecondOneBesideTheQueue => ["carrick-sync model::line::stops::many::two_beside_one_queue"
        says "a thread sleeps for ever"];
    /// A killed thread waits for what its last word needs. Then its memory ends as a whole, and it hears only what it has heard before.
    AtOnceIsOnlyAKill => ["carrick-sync model::line::many::even_a_last_word_ends"
        says "a thread sleeps for ever"];
    /// Whoever stays for its last word is sent away by the kill that brought it there.
    WhoStaysHearsEachKill => ["carrick-sync model::line::many::a_last_word_outlives_a_kill"
        says "a kill has ended a last word"];
    /// A thread lets something go and falls asleep. That ends only once the thread has left, and if it takes more than one part, nobody has the
    /// others.
    EndsAfterItsThreadHasGone => ["carrick-kernel model::lookouts::many::a_short_sleep_between_two_parts" says "REST: something ends in parts, and no thread is behind it",
        "carrick-kernel model::lookouts::ships::a_short_sleep_between_two_parts" says "REST: something ends in parts, and no thread is behind it"];
    /// A wait that may take for ever says that it's short. So its thread sleeps first, and finishes later what it has let go.
    ALongSleepIsMarkedShort => ["carrick-sync model::rest::many::a_sleeper_waits_for_its_own_rest" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_sleeper_waits_for_its_own_rest" says "a thread sleeps for ever"];
    /// The same for a wait that may go on with another deadline.
    ARearmingSleepIsMarkedShort => ["carrick-sync model::rest::many::a_rearming_sleeper_waits_for_its_own_rest" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_rearming_sleeper_waits_for_its_own_rest" says "a thread sleeps for ever"];
    /// Such a wait gets what it wants before it stands ready again, and its thread's word still names its place.
    AGrantedRearmKeepsItsPlace => ["carrick-sync model::rest::many::a_wake_before_it_rearms_leaves_no_place" says "its word still names a place that has gone",
        "carrick-sync model::rest::ships::a_wake_before_it_rearms_leaves_no_place" says "its word still names a place that has gone",
        "carrick-sync model::rest::many::a_wake_before_it_rearms_and_another_wait" says "I6: a thread begins a wait, and still has a place of an earlier one",
        "carrick-sync model::rest::ships::a_wake_before_it_rearms_and_another_wait" says "I6: a thread begins a wait, and still has a place of an earlier one"];
    /// The same for a wait at several gates.
    ASleepAtManyIsMarkedShort => ["carrick-sync model::rest::many::a_sleeper_at_two_gates_waits_for_its_own_rest" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_sleeper_at_two_gates_waits_for_its_own_rest" says "a thread sleeps for ever"];
    /// The same for the one place beside a line.
    ASleepBesideIsMarkedShort => ["carrick-sync model::rest::many::a_sleeper_beside_a_line_waits_for_its_own_rest" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_sleeper_beside_a_line_waits_for_its_own_rest" says "a thread sleeps for ever"];
    /// A thread has taken what it has to finish over a short sleep, and nobody says that something is loose again. So its next long sleep looks at one word, and sleeps.
    ARestComesBackUnseen => ["carrick-sync model::rest::many::a_short_sleep_and_then_a_long_one" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_short_sleep_and_then_a_long_one" says "a thread sleeps for ever"];
    /// Whoever runs a CPU's list does what the thread there has to finish too, however many parts that is, and nobody can pause.
    ADrainFinishesToo => ["carrick-kernel model::lookouts::many::a_pocket_goes_between_two_parts" says "a CPU has done what a thread has to finish",
        "carrick-kernel model::lookouts::ships::a_pocket_goes_between_two_parts" says "a CPU has done what a thread has to finish"];
    /// A CPU gives its pocket back while its thread has something to finish. That counts as something on the CPU's way, though it's the thread's.
    ARestIsOnItsWay => ["carrick-kernel model::lookouts::many::a_pocket_goes_between_two_parts" says "PAGE: a CPU says that its pocket is empty, and something is on its list",
        "carrick-kernel model::lookouts::ships::a_pocket_goes_between_two_parts" says "PAGE: a CPU says that its pocket is empty, and something is on its list"];
    /// A thread has got what it waits for, and finishes all that it has let go before it goes on.
    AllPartsComeFirst => ["carrick-sync model::rest::many::a_grant_ends_the_finishing" says "it goes on with its call",
        "carrick-sync model::rest::ships::a_grant_ends_the_finishing" says "it goes on with its call"];
    /// A thread is killed after a part, and leaves the others for later.
    AKilledOneStops => ["carrick-sync model::rest::many::a_kill_doesnt_end_the_finishing" says "a killed one does them all",
        "carrick-sync model::rest::ships::a_kill_doesnt_end_the_finishing" says "a killed one does them all"];
    /// A thread goes on with its call after a part, and before it does, it asks again whether its wait is over. A kill comes in between, and turns the
    /// answer round.
    TheDoorIsAskedTwice => ["carrick-sync model::rest::many::a_kill_comes_behind_a_grant" says "REST: a thread goes to sleep, and has something to finish",
        "carrick-sync model::rest::ships::a_kill_comes_behind_a_grant" says "REST: a thread goes to sleep, and has something to finish"];
    /// Nobody looks first whether there is anything to finish. So each sleep pays for a door that it doesn't need.
    EverySleepGoesThroughTheDoor => ["carrick-ladder a_reader_with_nothing_to_finish_looks_once" says "BeforeItLeft { looks: "];
    /// Whoever finishes what it has let go stops after one part.
    ADoorForOnePart => ["carrick-sync model::rest::many::the_drain_leaves_a_rest" says "how many parts are done",
        "carrick-sync model::rest::ships::the_drain_leaves_a_rest" says "how many parts are done"];
    /// Before it sleeps, a thread finishes what it has let go, and only then come its errands. One of those leaves a rest too.
    TheDoorStandsBeforeTheDrain => ["carrick-sync model::rest::many::the_drain_leaves_a_rest" says "REST: a thread goes to sleep, and has something to finish",
        "carrick-sync model::rest::ships::the_drain_leaves_a_rest" says "REST: a thread goes to sleep, and has something to finish"];
    /// What a thread waits for comes while it finishes something, and it goes to sleep all the same.
    ADoorForgetsTheWake => ["carrick-sync model::rest::many::a_wake_between_two_parts" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_wake_between_two_parts" says "a thread sleeps for ever",
        "carrick-sync model::line::many::the_first_in_line_has_a_rest" says "a thread sleeps for ever",
        "carrick-sync model::line::ships::the_first_in_line_has_a_rest" says "a thread sleeps for ever"];
    /// Whoever has changed a gate looks at the first few, and at nobody else.
    TheRestIsForgotten => ["carrick-sync model::rounds::many::a_change_reaches_all" says "a thread sleeps for ever",
        "carrick-sync model::rounds::ships::a_change_reaches_all" says "a thread sleeps for ever"];
    /// Something changes while another change is still on its way along the queue. Nobody goes back to those who have been looked at already.
    ANewChangeIsTheOldRound => ["carrick-sync model::rounds::many::a_newer_change_takes_over" says "I2: somebody waits for what is there",
        "carrick-sync model::rounds::ships::a_newer_change_takes_over" says "I2: somebody waits for what is there"];
    /// One drain changes many gates, and each of them looks at a few there. Whoever hears of one may change the next, and nobody pauses.
    EachChangeInADrainLooks => ["carrick-kernel model::shown::many::one_drain_looks_once" says "who has heard in one drain",
        "carrick-kernel model::shown::ships::one_drain_looks_once" says "who has heard in one drain"];
    /// A gate changes at a drain point, nobody waits there, and it says that somebody is left.
    AnEmptyQueueHasARest => ["carrick-kernel model::shown::many::nobody_waits_at_the_end" says "LEAVE: somebody still waits for a thing, and all have left",
        "carrick-kernel model::shown::ships::nobody_waits_at_the_end" says "LEAVE: somebody still waits for a thing, and all have left"];
    /// One hold looks at all who are old, however many they are.
    APortionIsAll => ["carrick-ladder a_byte_with_a_long_list_takes_short_holds" says "holds with 1000 lines",
        "carrick-ladder poll_lists::a_wake_looks_at_a_portion_of_a_long_list" says "looks in one hold"];
    /// Somebody joins who has just looked, and doesn't say so. So an old one stands behind those who have looked.
    WhoeverComesIsOld => ["carrick-sync gate::looks::a_hold_looks_at_a_portion" says "I16: an old one stands behind one who has looked"];
    /// Whoever was looked at stays in front, and hides all that are behind.
    WhoeverIsLookedAtStaysInFront => ["carrick-sync model::rounds::many::one_comes_between_two_portions" says "I16: an old one stands behind one who has looked",
        "carrick-sync model::rounds::ships::one_comes_between_two_portions" says "I16: an old one stands behind one who has looked"];
    /// Somebody writes what is there already, and that counts as a change. So all who wait are looked at for nothing.
    TheSameIsNews => ["carrick-sync gate::looks::a_hold_looks_at_a_portion" says "looks where nothing changes"];
    /// Somebody else has changed the gate meanwhile, and goes over all who wait. The first one goes on all the same.
    AnOldRoundGoesOn => ["carrick-sync gate::looks::a_hold_looks_at_a_portion" says "looks of an older change"];
    /// A hold asks everybody about something else that has come, while a round is on its way. That counts as the round's own look.
    AnyLookIsTheRounds => ["carrick-sync model::rounds::many::something_to_take_comes_between_two_portions" says "I2: somebody waits for what is there",
        "carrick-sync model::rounds::ships::something_to_take_comes_between_two_portions" says "I2: somebody waits for what is there"];
    /// Whoever has changed a gate goes from one portion to the next without a pause. So nobody else has that CPU until all have been looked at.
    NobodyComesBetweenPortions => ["carrick-sync gate::looks::a_hold_looks_at_a_portion" says "pauses of a whole round"];
    /// Somebody goes to the front of a queue in which objects wait, and doesn't get the queue's number.
    ANewFirstHasNoNumber => ["carrick-sync gate::looks::an_object_leaves_behind_a_new_first_one" says "O4: a node isn't in this gate's queue"];
    /// A clock's tree grows on one side, and nobody mends that. So it is as long as the queue.
    ATreeNeverTurns => ["carrick-sync gate::looks::whoever_comes_to_a_long_clock_looks_at_few" says "how many it looks at",
        "carrick-sync tree::tests::among_seven_thousand_it_looks_at_18" says "looks for one that comes"];
    /// Two places of a clock's tree change their places, and what was between them is lost.
    ATurnLosesASide => ["carrick-sync tree::tests::it_does_what_a_plain_list_does" says "one after the other"];
    /// Whoever leaves a clock's queue is still in its tree. So the next one who comes looks at somebody who may have gone.
    WhoLeavesStaysInTheTree => ["carrick-sync gate::looks::clocks_do_as_a_list_does" says "I17: a queue's tree isn't its queue"];
    /// A process has used so much, and whoever waited for that has just taken it back. The ring finds nobody, and doesn't say that somebody else waits for
    /// a later time. So nobody rings for that one.
    ARingForNobodyNamesNoNext => ["carrick-kernel model::bells::many::a_new_time_beside_a_ring" says "the goal is later than the first time",
        "carrick-kernel model::bells::ships::a_new_time_beside_a_ring" says "the goal is later than the first time"];
    /// A CPU rings for a time that nobody waits for any more. It takes that for a ring that came too early, and sets the same goal again, for ever.
    ARingForNobodyIsRungAgain => ["carrick-kernel model::bells::many::the_next_time_goes_beside_a_ring" says "the CPUs ring again and again",
        "carrick-kernel model::bells::ships::the_next_time_goes_beside_a_ring" says "the CPUs ring again and again"];
    /// A thread drains while it has something to finish, and nobody notices that at its next long sleep.
    ADrainForgetsTheRest => ["carrick-sync model::rest::many::a_drain_and_then_a_long_sleep" says "a thread sleeps for ever",
        "carrick-sync model::rest::ships::a_drain_and_then_a_long_sleep" says "a thread sleeps for ever"];
}
