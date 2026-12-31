//! What can go wrong in `signal.rs` and `signal/state.rs`, and who notices.
carrick_wire::mistakes! {
    /// A signal for one process stops its fork. So with a timer that is faster than its fork it never has a child.
    ATimerStopsAFork => [
        "carrick-guest-linux signal::state::tests::a_fork_looks_for_signals_to_many" says "Process, meanwhile",
        "carrick-ladder a_signal_to_the_one_that_forks" says "there is no new child"];
    /// A signal to a whole group is there before a fork begins, and only what comes later counts. The child never hears of it.
    AForkForgetsWhatWaits => [
        "carrick-guest-linux signal::state::tests::a_fork_looks_for_signals_to_many" says "Many, before it begins",
        "carrick-ladder a_signal_at_any_moment" says "strikes: not as on Linux"];
    /// Each process of a group gets the signal as if it were for that one alone. So whoever forks has a child that never hears of it.
    AGroupIsOneProcess => [
        "carrick-ladder a_signal_to_the_own_group_beside_a_fork" says "there is a new child",
        "carrick-ladder a_signal_to_another_group_beside_a_fork" says "there is a new child"];
    /// A thread takes a deadly signal, and its process ends only in the next hold. A second thread could begin a fork in between.
    TakenBeforeItEnds => [
        "carrick-guest-linux groups::many::a_signal_is_taken" says "a signal was taken, and its process goes on",
        "carrick-guest-linux groups::ships::a_signal_is_taken" says "a signal was taken, and its process goes on"];
    /// SIGCHLD is sent before the child is there for `wait4`. With a handler for it, a wait for that child is interrupted now and then.
    TheSignalComesFirst => ["carrick-kernel model::sleeps::many::a_child_ends_beside_its_wait"
        says "a child's own signal has cut the wait for it short"];
    /// A signal that a process ignores is thrown away although it is held back. Linux keeps it, because the process may want
    /// something else by the time it lets it through.
    IgnoredBeforeHeldBack => [
        "carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder random_signals_do_what_linux_says" says "not as on Linux"];
    /// A process ignores a signal that waits, and later that one still ends it.
    AnIgnoredOneStillWaits => ["carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what waits after"];
    /// A thread sleeps in a call, and a signal that should end that doesn't wake it.
    AWaitThatHearsNothing => [
        "carrick-ladder a_signal_ends_a_wait_for_a_child" says "nobody has come to place",
        "carrick-ladder a_signal_ends_a_pipes_wait" says "in a read",
        "carrick-ladder meetings::a_read_of_the_input_goes_on_beside_a_signal" says "the thread hears of it, and its read goes on (BehindAHandler)"];
    /// A call goes on for long without waiting, and never looks whether a signal has come.
    LongCallIsDeafToSignals => [
        "carrick-ladder a_signal_ends_a_long_getrandom" says "it went on to the end",
        "carrick-ladder a_signal_ends_a_long_fork" says "it went on to the end"];
    /// A signal waits that its thread no longer holds back, and the thread goes on as if there were none.
    UnblockDoesntLook => [
        "carrick-guest-linux signal::state::tests::walks_that_take_turns_miss_nobody" says "a signal waits, and nobody will hear of it",
        "carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder random_signals_do_what_linux_says" says "not as on Linux"];
    /// A thread takes what waits for its process before what waits for itself.
    ProcessBeforeThread => ["carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what has ended it"];
    /// SIGSEGV and SIGHUP wait, and the thread takes SIGHUP first, because its number is lower.
    TheLowestIsAlwaysFirst => ["carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what has ended it"];
    /// SIGTSTP comes while SIGCONT waits, and then both wait.
    AStopKeepsTheContinue => ["carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what waits after"];
    /// A signal from inside its container ends process 1.
    ProcessOneDies => [
        "carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder a_program_without_a_handler_goes_on" says "what the program says next"];
    /// What waits for a parent also waits for the child that it makes.
    ChildInheritsWhatWaits => [
        "carrick-guest-linux signal::state::tests::random_steps_do_what_linux_says" says "what waits after",
        "carrick-ladder random_signals_do_what_linux_says" says "not as on Linux"];
    /// A process ignores SIGCHLD and holds it back, and finds it waiting after its child's end.
    IgnoredSigchldWaits => ["carrick-ladder an_ignored_sigchld_isnt_kept" says "carrick's answers to"];
    /// A signal ends a process, and its parent hears that it was SIGKILL.
    EverySignalIsSigkill => [
        "carrick-ladder the_first_deadly_signal_counts" says "nobody has come to place",
        "carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// `kill` of nobody with a number that no signal has says EINVAL. Linux looks for the process first, and says ESRCH.
    ABadSignalComesFirst => ["carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// `tgkill` names a process and a thread of another one, and the signal goes there all the same.
    AnyProcessHasTheThread => ["carrick-ladder a_signal_reaches_whom_it_means" says "not as on Linux"];
    /// Whoever only asks for the mask hears that it should have said how to change it.
    HowIsAlwaysRead => [
        "carrick-ladder a_mask_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "rt_sigprocmask: not as on Linux"];
    /// A thread takes its other stack away while it's on it.
    TheStackInUseCanChange => [
        "carrick-ladder another_stack_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "sigaltstack: not as on Linux"];
    /// Somebody writes where nobody reads, and gets EPIPE but no SIGPIPE.
    NobodyHearsOfABrokenPipe => [
        "carrick-ladder a_broken_pipe_ends_its_writer" says "how the parent ended",
        "carrick-ladder a_writer_hears_how_much_went_in" says "it holds SIGPIPE back"];
    /// A program holds SIGSEGV back and makes a mistake. Its handler runs all the same, where Linux ends the process.
    AFaultRunsAHeldBackHandler => ["carrick-ladder a_childs_mistake_runs_its_handler" says "how: Exited, code: 3"];
    /// A handler with `SA_RESETHAND` runs for a mistake, and stays. So the same mistake brings it back again and again, where Linux ends the
    /// process at the second one.
    AFaultForgetsOneShot => ["carrick-ladder a_childs_mistake_runs_its_handler" says "how: Exited, code: 3"];
    /// The handler hears in which page the mistake is, and not where.
    TheAddressIsThePages => ["carrick-ladder cases_that_run_already_a_m" says "faults: not as on Linux"];
    /// A handler has mended a page, and the program goes on behind the instruction that needed it.
    TheHandlerSkipsTheInstruction => ["carrick-ladder cases_that_run_already_a_m" says "faults: not as on Linux"];
    /// A vector mistake that the program has masked, and that was noted before, is taken for the one that has just happened.
    MaskedMistakesCount => ["carrick-guest-linux regs::tests::an_older_mistake_that_is_masked_doesnt_count" says "which mistake"];
    /// On x86-64 a program runs data that nobody has touched yet, and the error code says that no page is there.
    DataIsNeverThere => ["carrick-guest-linux regs::tests::each_mistake_has_its_signal_on_x86" says "only data"];
    /// A signal comes later, and its frame doesn't say what the CPU said about the thread's last mistake.
    NobodyKnowsTheLastFault => ["carrick-ladder cases_that_run_already_a_m" says "after_a_fault: not as on Linux"];
    /// On x86-64 the error code of a mistake in the kernel's half says whether our kernel has something there.
    TheKernelsHalfIsEmpty => ["carrick-guest-linux regs::tests::each_mistake_has_its_signal_on_x86" says "the kernel's half"];
    /// On arm64 a breakpoint takes away what the CPU said about the thread's last mistake.
    ABreakpointIsTheLastFault => ["carrick-guest-linux regs::tests::each_mistake_has_its_signal_on_arm64" says "a breakpoint"];
    /// On arm64 a frame has another level than Linux's for an address outside of the program's half.
    AnotherLevelOutside => ["carrick-guest-linux regs::tests::each_mistake_has_its_signal_on_arm64" says "one fixed level"];
    /// On arm64 a frame has a syndrome for an instruction that doesn't exist.
    EachMistakeHasASyndrome => ["carrick-guest-linux regs::tests::each_mistake_has_its_signal_on_arm64" says "what the frame shows"];
    /// SIGSTOP comes to a process that isn't process 1. `kill` says that all is well, and the process goes on.
    AStopDoesNothing => ["carrick-ladder a_process_stops_and_goes_on" says "how the parent ended"];
    /// A process has held SIGTSTP back and lets it through. It goes on, and nobody hears that it should have stopped.
    AStopThatWaitedIsForgotten => ["carrick-ladder a_process_stops_and_goes_on" says "how the parent ended"];
    /// A program has room for half a set of signals, and `rt_sigpending` writes a whole one over whatever comes behind.
    AShortSetIsWhole => ["carrick-ladder half_a_set_is_unwritten" says "how the parent ended"];
    /// A program has a handler for the end of its children. It never runs, and nobody hears of that.
    ChildrenEndUnheard => ["carrick-ladder a_handler_hears_of_a_childs_end" says "a handler for SIGCHLD"];
    /// A handler hears that process 1 has sent its signal with `kill`, whoever it was.
    EverybodyIsProcessOne => ["carrick-ladder cases_that_run_already_n_z" says "who_sent: not as on Linux"];
    /// The embedder asks a program to end, and its handler hears that it was the program itself.
    ItHasAskedItself => ["carrick-ladder a_program_is_asked" says "what the program says next"];
    /// `tgkill` and `tkill` say `SI_USER`, as `kill` does. So a C library takes its own signal for a stranger's.
    ATgkillIsAKill => ["carrick-ladder cases_that_run_already_n_z" says "who_sent: not as on Linux"];
    /// Two send the same signal while it's held back, or two children end. It comes once, and names the second one.
    TheLastSenderCounts => [
        "carrick-ladder cuts::a_handler_hears_which_child_has_ended" says "how the parent ended",
        "carrick-ladder cases_that_run_already_n_z" says "who_sent: not as on Linux"];
    /// A signal waits for the thread and for the process, from two senders. The thread's own comes first, and names the process's sender. So a SIGCHLD
    /// that a program has sent itself with `tkill` tells of a child.
    AThreadsOwnHasTheProcessesSender => [
        "carrick-ladder cuts::a_signal_by_hand_tells_of_no_child"
            says "it sends SIGCHLD to the thread: how the parent ended",
        "carrick-ladder cases_that_run_already_n_z" says "who_sent: not as on Linux"];
    /// A program has ignored the signal of a child that ended, and sends itself another SIGCHLD later. That one tells of the child.
    AnIgnoredChildIsStillNews => ["carrick-ladder cuts::a_signal_by_hand_tells_of_no_child"
        says "it has ignored SIGCHLD in between: how the parent ended"];
    /// All threads of a process share one signal mask, so one thread blocking signals blocks them for its siblings too.
    OneMaskForAll => [
        "carrick-ladder threads::a_glibc_thread_exit_does_not_block_siblings" says "all three children ended as expected",
        "carrick-ladder threads::two_threads_sleep_with_their_own_masks" says "one call sleeps in another",
        "carrick-ladder a_thread_that_masks_all_and_exits_leaves_siblings_open" says "carrick's answers to"];
    /// A thread was told of a signal and holds it back before it has looked. No other thread hears of it.
    NobodyAnswersAfterABlock => ["carrick-guest-linux signal::state::tests::walks_that_take_turns_miss_nobody" says "a signal waits, and nobody will hear of it"];
    /// A thread that has begun to leave still says that it takes signals. A walk tells it and nobody else, and then it has gone.
    TheDeadStillAnswer => [
        "carrick-guest-linux signal::state::tests::walks_that_take_turns_miss_nobody" says "a signal waits, and nobody will hear of it",
        "carrick-guest-linux signal::state::tests::each_order_of_leaving_misses_nobody" says "a signal waits, and nobody will hear of it"];
    /// A thread waits where only a kill cuts it short, and hears of SIGTSTP. Another thread takes that, and stands before the first one is back.
    AStopIsPassedOn => [
        "carrick-guest-linux signal::state::tests::a_stop_waits_for_the_first_thread" says "whether the other one hears of",
        "carrick-guest-linux folders::tests::a_stop_waits_for_whoever_waits_for_a_folder" says "whether the other thread goes on until the first one is back"];
    /// SIGTSTP comes to a process whose first thread sleeps in `vfork`, and the last thread takes it. That one stands before the child has let go.
    AStopTakesTheLastThread => [
        "carrick-ladder vfork::a_stop_waits_until_the_memory_is_back" says "nobody has come to place"];
    /// Several threads leave at once, and one has gone. The last one of them loses its place instead, as if that one always went first.
    TheLastToLeaveGoes => ["carrick-guest-linux signal::state::tests::each_order_of_leaving_misses_nobody" says "an earlier one goes first: who has a place"];
    /// A thread blocks or leaves while a process-directed signal waits, and nobody tells an eligible sibling.
    NobodyPassesItOn => [
        "carrick-guest-linux signal::state::tests::walks_that_take_turns_miss_nobody" says "a signal waits, and nobody will hear of it",
        "carrick-guest-linux signal::state::tests::each_order_of_leaving_misses_nobody" says "a signal waits, and nobody will hear of it",
        "carrick-guest-linux signal::state::tests::a_thread_made_beside_a_walk_misses_nothing" says "a new thread never hears of",
        "carrick-ladder threads::whoever_was_told_holds_it_back" says "all paths passed the signal on"];
    /// Each change of a mask takes the kernel's lock twice, the second time to pass on nothing.
    AnEmptySetTakesTheLock => ["carrick-ladder holds::a_changed_mask_takes_one_hold"
        says "how often two new masks take the kernel's lock"];
    /// A thread was told of a signal, and falls asleep in `rt_sigsuspend` with a mask that holds it back. No other thread hears of it.
    AShortMaskIsNobodysNews => ["carrick-ladder threads::whoever_was_told_falls_asleep_without_it"
        says "the other thread took it, and woke the first one"];
    /// The same, and the mask is that of a handler that begins.
    AHandlersMaskIsNobodysNews => ["carrick-ladder threads::whoever_was_told_holds_it_back"
        says "all paths passed the signal on (sa_mask)"];
    /// The same, and the mask comes back as a handler ends.
    TheWayBackIsNobodysNews => ["carrick-ladder threads::whoever_was_told_ends_its_handler"
        says "the other thread took it while the first one held it back"];
    /// The same, but the thread waits for a folder's turn, and only a signal that ends its program is let through there.
    AFirmSleepIsNobodysNews => ["carrick-guest-linux folders::tests::two_wait_for_a_folder_and_one_sleeps"
        says "the one that sleeps never heard of the signal"];
    /// A thread that leaves may be told of a signal until it has gone. Its sibling has joined it and holds that signal back, and the process dies.
    WhoeverLeavesStillTakesSignals => [
        "carrick-ladder threads::a_signal_beside_a_thread_that_goes" says "another thread than the leaving one took the signal",
        "carrick-ladder threads::a_thread_that_leaves_takes_no_signal" says "nobody takes a signal that would kill"];
    /// Another thread has its process's name from now on, and its signals have moved along with that. A walk on its way through the process has
    /// just passed the place where they are now.
    SignalsMoveWithAName => [
        "carrick-guest-linux family::tests::a_walk_finds_a_thread_with_a_new_name" says "what waits behind SIGCONT and a new name",
        "carrick-guest-linux names::many::a_name_beside_sigcont" says "SIGCONT has left a stop signal behind",
        "carrick-guest-linux names::ships::a_name_beside_sigcont" says "SIGCONT has left a stop signal behind",
        "carrick-guest-linux names::many::a_name_beside_a_signal_for_all" says "somebody could take the signal, and never hears of it",
        "carrick-guest-linux names::ships::a_name_beside_a_signal_for_all" says "somebody could take the signal, and never hears of it",
        "carrick-ladder s2_ends_as_on_linux" says "every live thread has signal state"];
    /// A thread has its process's name, and that still leads to the signals of the first one, which has gone.
    ANameStaysWithTheFirst => [
        "carrick-guest-linux names::many::a_name_beside_a_signal_for_it" says "the process's own number, and what waits",
        "carrick-guest-linux names::ships::a_name_beside_a_signal_for_it" says "the process's own number, and what waits"];
    /// Whoever asks for its process's name gets it. The first thread would take its own process out of the family.
    AnybodyGetsTheName => [
        "carrick-guest-linux family::tests::only_another_thread_gets_the_name" says "the first thread has the name"];
    /// A thread has its process's name, and itself still knows the old number, which is nobody's.
    AThreadKeepsItsOldNumber => [
        "carrick-guest-linux family::tests::only_another_thread_gets_the_name" says "the number that the thread itself knows",
        "carrick-guest-linux names::ships::a_name_beside_a_fork_elsewhere" says "a thread leaves, and its number is somebody else's"];
    /// Whoever takes a signal back looks for the next thread, and then goes down the tree once more to change it. With many threads and full
    /// rows such a hold would be too long.
    ALookGoesDownTwice => ["carrick-guest-linux signal::state::tests::the_longest_hold_fits_a_thousand_threads" says "a look goes down once"];
    /// A walk also goes to threads that came after it had begun. If they come fast enough, it never ends.
    AWalkFollowsNewThreads => [
        "carrick-guest-linux signal::state::tests::new_threads_hold_no_walk_up" says "still goes after threads that came later"];
    /// A thread-directed signal goes to the process queue instead of its target thread, so a sibling can steal it.
    ASignalGoesWithTheWrongThread => [
        "carrick-ladder threads::a_signal_goes_to_its_thread" says "each thread took its own signal",
        "carrick-ladder threads::a_signal_finds_a_new_and_busy_thread" says "the new thread took the signal, and no other",
        "carrick-ladder threads::a_sibling_cuts_a_read_of_the_input_short" says "the signal has cut the sibling's read short",
        "carrick-ladder meetings::a_read_of_the_input_goes_on_beside_a_signal" says "the thread hears of it, and its read goes on (HeldBack)",
        "carrick-ladder tgkills::a_signal_for_a_busy_thread" says "a handler runs for a thread that is there, ItsProgram",
        "carrick-ladder tgkills::a_signal_right_after_clone" says "a handler runs for a thread that is there, ItsBeginning"];
    /// Unblocking a signal forgets to check what waits for the process.
    AMaskForgetsWhatWaits => [
        "carrick-ladder threads::unblocking_finds_process_signals" says "unblocking took the waiting signal",
        "carrick-ladder threads::a_signal_beside_a_new_thread" says "new thread inherited mask and took the signal"];
    /// A caught signal alerts a thread in an uninterruptible wait instead of passing over it to a sibling that can take it.
    OnlyFatalTakesCaughtSignal => [
        "carrick-kernel model::sleeps::many::two_wait_only_fatal_and_one_pauses_once" says "a thread sleeps for ever",
        "carrick-kernel model::sleeps::ships::two_wait_only_fatal_and_one_pauses_once" says "a thread sleeps for ever"];
    /// `kill` hasn't finished one process of a group when its hold ends. It finishes that one, and forgets everybody behind it.
    AKillEndsWithALongOne => [
        "carrick-kernel model::exits::many::a_group_signal_beside_an_end" says "3 was in the group all the time, and the signal passed it by",
        "carrick-kernel model::exits::ships::a_group_signal_beside_an_end" says "3 was in the group all the time, and the signal passed it by"];
    /// A portioned `SIG_IGN` clear keeps deleting `for_thread` signals in later holds after a handler was installed.
    IgnoreClearRunsOnAfterHandler => [
        "carrick-guest-linux signal::state::tests::a_signal_after_a_later_handler_stays" says "a signal sent after the handler was set is gone"];
    /// SIGCONT clears stop signals in several holds, and goes on with that although a newer stop signal has come and has taken it back.
    StopContClearRunsOnAfterNew => [
        "carrick-guest-linux signal::state::tests::a_stop_after_sigcont_stays" says "a stop sent after SIGCONT is gone"];
    /// Clearing `for_thread` or skipping non-matching processes isn't counted in the spinlock hold budget.
    ClearIsFreeInBudget => [
        "carrick-guest-linux signal::state::tests::sigcont_stays_within_hold_budget" says "SIGCONT hold exceeded budget",
        "carrick-guest-linux family::tests::kill_past_others_stays_within_hold_budget" says "kill hold exceeded budget"];
    /// A hold looks at fewer threads than it has time for. Nothing goes wrong, and a signal to many threads takes the lock more often.
    AHoldLooksAtFewer => [
        "carrick-guest-linux signal::state::tests::portioned_delivery_keeps_holds_short" says "200 threads, and 64 looks in a hold",
        "carrick-guest-linux signal::state::tests::the_last_of_a_thousand_threads_is_found" says "1,000 threads, and 64 looks in a hold"];
    /// A process has very many threads, and SIGCONT clears their stop signals again and again. `kill` never comes back.
    AClearingBeginsAgain => [
        "carrick-guest-linux signal::state::tests::each_walk_comes_to_its_end" says "a walk gets on with each step",
        "carrick-ladder threads::sigcont_comes_back_with_63_threads" says "a walk gets on with each step",
        "carrick-ladder threads::sigcont_comes_back_with_64_threads" says "a walk gets on with each step",
        "carrick-ladder threads::sigcont_comes_back_with_65_threads" says "a walk gets on with each step"];
    /// A newer stop signal comes while an older one still clears SIGCONT, and the older one is gone. Real Linux keeps both.
    ANewerOneDropsTheOlder => [
        "carrick-guest-linux signal::state::tests::what_crosses_is_as_on_linux" says "what waits in the end"];
    /// A process ends, and each of its children has as many looks in that hold as if it were alone there.
    EachHasItsOwnBudget => [
        "carrick-guest-linux family::tests::a_parents_end_is_short" says "steps in one hold",
        "carrick-guest-linux family::tests::a_threads_end_is_told_in_short_holds" says "steps in one hold"];
    /// `kill` goes through thousands of threads, and nobody else has its CPU meanwhile.
    AKillKeepsItsCpu => [
        "carrick-guest-linux family::tests::a_long_kill_gives_its_cpu_away" says "how often it gives its CPU away"];
    /// When a child's end sends two signals past the first portion, the second overwrites the first's unfinished walk.
    SecondChildSignalIsDropped => [
        "carrick-guest-linux family::tests::all_who_hear_of_an_end_hear_all_of_it" says "who isn't done when the lock is open",
        "carrick-guest-linux signal::state::tests::both_child_signals_continue_past_portion" says "both unfinished child signals continued"];
    /// A child ends just before its parent sleeps in `rt_sigsuspend`. The signal waits, and so does the parent, for ever.
    ASleepOverWhatWaits => [
        "carrick-kernel model::sleeps::many::a_child_ends_beside_a_sleep" says "a thread sleeps for ever",
        "carrick-ladder cuts::a_child_ends_and_its_parent_wakes" says "before its parent's sleep"];
    /// A process stops in the middle of `rt_sigsuspend` and goes on. A signal that only the call's mask holds back came meanwhile, and its handler
    /// doesn't run until something else ends the call.
    AStopKeepsTheMaskOfACall => ["carrick-ladder cuts::a_stop_gives_a_signal_to_a_call_that_holds_it_back" says "nobody has come to place 1"];
    /// Behind `rt_sigsuspend` and its handler a program still holds back what it said for its sleep. A shell then takes the next SIGCHLD while it
    /// looks at its list of jobs.
    TheOldMaskIsLost => [
        "carrick-kernel model::sleeps::ships::a_child_ends_beside_a_sleep" says "what it held back before",
        "carrick-ladder cuts::a_sleeps_mask_is_gone_behind_it" says "how the parent ended"];
    /// A `ppoll` has found something, and the program goes on with the set that was for the sleep alone. So a shell that reads a line takes a
    /// signal in the middle of its own work.
    ASleepKeepsItsMask => ["carrick-ladder polls::a_byte_wins_over_what_a_poll_lets_through"
        says "ppoll lets the signal through: true"];
    /// A handler with `SA_RESTART` runs in the middle of a `read`, and that answers EINTR. Most programs don't expect it.
    RestartIsForgotten => ["carrick-ladder cuts::a_handler_decides_what_a_call_answers" says "read, with SA_RESTART",
        "carrick-ladder meetings::a_read_of_the_input_goes_on_beside_a_signal" says "the thread hears of it, and its read goes on (BehindAHandler)",
        "carrick-ladder eventfds::a_handler_ends_a_sleep_at_an_eventfd" says "with SA_RESTART, it reads: true"];
    /// A handler without `SA_RESTART` runs in the middle of a `read`, and that sleeps on. So Ctrl-C ends no prompt.
    EveryCallIsMadeAgain => ["carrick-ladder cuts::a_handler_decides_what_a_call_answers" says "read, without SA_RESTART",
        "carrick-ladder eventfds::a_handler_ends_a_sleep_at_an_eventfd" says "without SA_RESTART, it reads: true"];
    /// `rt_sigsuspend` is made again behind a handler with `SA_RESTART`. The signal has gone by then, and nothing wakes the program.
    ASleepGoesOnBehindItsHandler => ["carrick-ladder cuts::a_child_ends_and_its_parent_wakes" says "with SA_RESTART"];
    /// Two signals come at once, and the handler of the second one says whether the call is made again.
    TheLastSignalDecides => ["carrick-ladder cuts::the_first_of_two_signals_decides" says "only the first has SA_RESTART"];
    /// A child sends its parent a signal and ends, before that one runs again. Its `wait4` answers EINTR, and the child is there.
    ASignalWinsOverWhatIsThere => ["carrick-ladder cuts::what_is_there_wins_over_a_signal" says "how the parent ended"];
    /// A signal to everybody comes in the middle of a `fork`, and the handler has no `SA_RESTART`. The program hears that it was interrupted,
    /// which no program expects of `fork`.
    AForkIsNeverMadeAgain => ["carrick-ladder a_handler_comes_before_a_fork" says "process 1 has heard of its child"];
    /// A process may leave a core file and ends of SIGQUIT. There is none, its parent isn't told of one, and nobody hears of that.
    NoCoreAndNobodyHears => ["carrick-ladder a_core_that_nobody_writes_is_counted" says "cores were counted"];
    /// A child begins as if its parent had never said what it wants done with a signal.
    AChildForgetsTheActions => [
        "carrick-guest-linux family::tests::ignored_children_leave_nothing" says "what a child has of its parent",
        "carrick-ladder a_child_has_a_copy_of_what_its_parent_said" says "how the parent ended"];
    /// A child knows what its parent wants done with the first signals, and nothing of those that signal(7) calls real-time ones.
    AChildForgetsTheLateActions => ["carrick-ladder a_child_has_every_action_of_its_parent"
        says "how the parent ended"];
    /// A child holds back no signal, whatever its parent does.
    AChildHoldsNothingBack => ["carrick-ladder a_child_has_a_copy_of_what_its_parent_said"
        says "how the parent ended"];
    /// A child has no other stack for its handlers, although its parent has one, and that one is in the child's memory too.
    AChildHasNoOtherStack => ["carrick-ladder a_child_has_a_copy_of_what_its_parent_said"
        says "how the parent ended"];
    /// A new program has a handler that was in the memory of the old one.
    HandlersSurviveAnExec => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A shell starts a program that is to ignore a signal, and that ends it.
    NobodyIgnoresAnyMore => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A signal is ignored, and its action still has the old program's flags, restorer and mask.
    FlagsSurviveAnExec => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A new program has another stack for its handlers, somewhere in the memory of the old one.
    TheOtherStackStays => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A new program can't see that the old one's other stack had `SS_AUTODISARM`.
    AnExecForgetsAFlag => ["carrick-ladder a_new_program_has_one_flag_of_the_old_stack" says "carrick's answers to"];
    /// A new program holds back no signal, whatever the old one held back.
    AnExecHoldsNothingBack => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A signal waits for a process that holds it back, and a new program never hears of it.
    AnExecForgetsWhatWaits => ["carrick-ladder a_new_program_has_the_signals_that_wait" says "carries: not as on Linux"];
    /// SIGQUIT comes during an `execve`. The thread is told to take it, and the new program begins without a look.
    AnExecForgetsItsAlert => ["carrick-ladder sigquit_during_an_execve" says "the new program runs"];
    /// The same for a signal that waits for the thread alone.
    AnExecForgetsWhatWaitsForItsThread => ["carrick-ladder a_new_program_has_the_signals_that_wait" says "carries: not as on Linux"];
    /// A program wants a child that sends SIGTERM when it ends. It gets one, and never hears of its end.
    AnotherLastSignalIsUnheard => ["carrick-ladder a_childs_last_signal_does_what_a_kill_does"
        says "how the parent ended"];
    /// A signal with a handler is taken on the way out, and the handler never runs.
    AHandlerNeverRuns => [
        "carrick-ladder cases_that_run_already_a_m" says "bad_frames: not as on Linux",
        "carrick-ladder handlers::a_handler_runs_at_every_way_out" says "handler ran",
        "carrick-ladder cuts::a_child_ends_and_its_parent_wakes" says "how the parent ended"];
    /// There is no memory for a handler's frame. The signal is lost, and the program goes on as if nobody had sent one.
    NobodyHearsOfALostFrame => ["carrick-ladder memory_may_run_out_anywhere_since_slice_5"
        says "abort at Tgkill: nobody has said that this may come of it"];
    /// A thread is killed while it waits for a frame's memory, and that ends its process as if there were none. A sibling's `execve` may have
    /// killed it, and then the new program ends.
    AKilledFrameEndsTheProcess => ["carrick-ladder in_line::an_exec_ends_a_sibling_whose_handler_wants_memory"
            says "the killed have left the line, and everybody else goes on",
        "carrick-ladder in_line::an_exec_ends_a_sibling_whose_way_back_wants_memory"
            says "the killed have left the line, and everybody else goes on"];
    /// The buffer for a signal's frame is one piece of more than a page, as arm64's frame needs it. So a program's first handler ends it
    /// where no two free frames are side by side.
    AFrameLiesInOnePiece => [
        "carrick-guest-linux signal::deliver::tests::a_long_frame_lies_in_two_pages" says "room for a frame, and no two free frames",
        "carrick-ladder a_handler_needs_no_neighbours" says "PAGE: somebody can't do without a long run"];
    /// Room for a handler's frame asks as a call does that can go on without it. So the program ends for want of memory, and not the largest one.
    AFramesRoomCanDoWithout => ["carrick-ladder handlers::a_frame_runs_out_of_memory_anywhere"
        says "a child without memory for a frame is killed"];
    /// Only the first page of a frame is copied, and arm64's is longer.
    TheEndOfAFrameStaysBehind => [
        "carrick-guest-linux signal::deliver::tests::a_long_frame_lies_in_two_pages" says "the program has another frame"];
    /// `rt_sigreturn` reads the frame from user memory a second time after validating it.
    TheFrameIsReadTwice => [
        "carrick-ladder handlers::a_shared_frame_changes_while_it_is_read" says "second read"];
    /// Handler delivery updates the thread's signal mask before writing the frame, corrupting the mask if the write fails.
    TheMaskChangesBeforeTheFrame => [
        "carrick-ladder cases_that_run_already_a_m" says "bad_frames: not as on Linux"];
    /// `rt_sigreturn` allows `SIGKILL` or `SIGSTOP` to be placed in the restored signal mask.
    KillCanBeHeldBack => [
        "carrick-ladder handlers::a_handler_cannot_block_sigkill_on_return" says "SIGKILL"];
    /// Handler entry on x86-64 leaves the interrupted program's vector state in the handler instead of resetting it.
    TheHandlerHasOldVectors => [
        "carrick-ladder handlers::a_handler_runs_at_every_way_out" says "handler extra"];
    /// A handler runs on a stack with `SS_AUTODISARM`, and that stays set. So the next handler would write over the first one's frame.
    TheOtherStackStaysSet => [
        "carrick-ladder handlers::the_other_stack_is_put_aside_and_comes_back" says "how the program ended"];
    /// The way back from a handler doesn't look at the frame's `uc_stack`. After the first handler, a program with `SS_AUTODISARM` has no
    /// other stack any more.
    TheOtherStackDoesntComeBack => [
        "carrick-ladder handlers::the_other_stack_is_put_aside_and_comes_back" says "how the program ended",
        "carrick-ladder cases_that_run_already_n_z" says "other_stack: not as on Linux"];
    /// A handler on the other stack changes its frame's `uc_stack`. x86-64 asks where the handler was, and arm64 where the program goes on.
    AnotherStackPointerDecides => [
        "carrick-ladder handlers::a_handler_on_the_other_stack_cant_change_it" says "how the program ended",
        "carrick-ladder cases_that_run_already_n_z" says "other_stack: not as on Linux"];
    /// A second handler's frame says that its thread is on the other stack. `sigaltstack` says so there, and a frame doesn't.
    AFrameSaysWhereItIs => [
        "carrick-ladder handlers::a_frame_says_how_the_other_stack_was_set" says "how the program ended",
        "carrick-ladder cases_that_run_already_n_z" says "other_stack: not as on Linux"];
    /// A signal comes that a handler's `sa_mask` holds back, and its handler runs over the first one.
    AHandlersMaskIsForgotten => [
        "carrick-ladder handlers::a_signal_that_a_handler_holds_back_comes_after_it" says "how the program ended"];
    /// The way back from a handler lets a signal through, and the thread doesn't look for one.
    NobodyLooksAfterAHandler => [
        "carrick-ladder handlers::a_signal_that_a_handler_holds_back_comes_after_it" says "how the program ended"];
    /// `signal::breathe` cuts a long non-waiting call short when a caught signal arrives instead of leaving it for the way out.
    ABreathTakesAHandlersSignal => [
        "carrick-ladder handlers::a_long_call_keeps_a_handlers_signal" says "answer"];
    /// A handler comes without `SA_RESTORER`, and goes back to whatever its action says all the same. On x86-64 it should never run.
    EveryActionHasARestorer => ["carrick-ladder cases_that_run_already_n_z" says "way_back: not as on Linux"];
    /// A child has a copy of its parent's memory, and nobody says where the page is in there that a handler goes back to.
    AChildHasNoWayBack => ["carrick-ladder cases_that_run_already_n_z"
        says "way_back: the kernel gives up: each program has one from its start"] only_on "aarch64";
    /// The same for a program that has taken another one's place.
    ANewProgramHasNoWayBack => ["carrick-ladder cases_that_run_already_n_z"
        says "way_back: the kernel gives up: each program has one from its start"] only_on "aarch64";
    /// A program has moved the page where its handlers go back to, and the next handler goes to the old place, where nothing is.
    AMovedWayBackIsForgotten => [
        "carrick-ladder cases_that_run_already_a_m" says "moved_way_back: not as on Linux"] only_on "aarch64";
    /// A new thread has the other stack of the one that has made it. Two handlers would run on it at once.
    ANewThreadHasItsMakersStack => ["carrick-ladder threads::a_new_thread_has_no_other_stack"
        says "how the parent ended"];
    /// SIGCONT takes the stop signals back that wait, and nothing more. Whoever stands stays there.
    SigcontEndsNoStop => [
        "carrick-guest-linux family::tests::a_parent_hears_of_a_stop_once" says "SIGCHLD as it goes on",
        "carrick-guest-linux stops::many::one_leaves_as_the_other_stops" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::one_leaves_as_the_other_stops" says "a thread sleeps for ever"];
    /// SIGCONT comes when some threads stand and others still run. Nobody tells the first ones that they go on.
    OnlyIfAllStoodTheyLook => [
        "carrick-guest-linux family::tests::sigcont_comes_before_all_stand" says "who looks after SIGCONT"];
    /// The same when none of them stands yet. Somebody may be on the way to that, or a signal waits that only the end of the halt lets through.
    IfAllRanNobodyLooks => [
        "carrick-guest-linux family::tests::sigcont_comes_before_all_stand" says "who looks after SIGCONT"];
    /// Some threads stood when SIGCONT came, and the parent hears nothing.
    AStopCutShortIsUnheard => [
        "carrick-guest-linux family::tests::sigcont_comes_before_all_stand" says "SIGCHLD if so many stood",
        "carrick-guest-linux stops::many::a_stop_is_cut_short_in_an_execve" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_stop_is_cut_short_in_an_execve" says "a thread sleeps for ever"];
    /// The same, and SIGCHLD says that the child goes on. Real Linux says that it has stopped.
    AStopCutShortSaysItGoesOn => [
        "carrick-guest-linux family::tests::sigcont_comes_before_all_stand" says "SIGCHLD if so many stood"];
    /// The same, and a wait says that the child stands. It runs.
    AStopCutShortStands => [
        "carrick-guest-linux family::tests::sigcont_comes_before_all_stand" says "a wait for a stop"];
    /// A process with more than 64 threads has to stand. Only those hear of it that the first hold reaches.
    OnlyTheFirstOnesHaveToStand => [
        "carrick-guest-linux family::tests::all_of_many_threads_have_to_stand" says "who has to stand"];
    /// A stop signal waits in one thread, and SIGCONT is on its way to that. The thread still stops.
    AStopOutlivesTheContinue => [
        "carrick-guest-linux signal::state::tests::a_stop_is_void_after_sigcont" says "a stop outlives SIGCONT"];
    /// SIGTERM comes to a process that stands, and ends it at once.
    ASignalEndsAStoppedProcess => [
        "carrick-ladder only_a_kill_ends_a_process_that_stands" says "how the parent ended"];
    /// The same, and a thread in a long copy finds it.
    ABreathEndsAStoppedProcess => [
        "carrick-guest-linux signal::state::tests::a_halt_comes_before_everything" says "a breath of a process that stands"];
    /// A signal with a handler comes to a process that stands. Once that goes on, the handler doesn't run.
    ASignalDuringTheStopIsForgotten => [
        "carrick-ladder a_process_stops_and_goes_on" says "how the parent ended"];
    /// A thread is counted as one that stands, and its process goes on before it sleeps. So it takes its call for one that never stood.
    OnlyWhoeverSleepsHasStood => [
        "carrick-guest-linux stops::many::a_thread_hears_that_it_stood" says "its parent has seen it stand, and the thread doesn't know"];
    /// A process has to stand, and one of its threads calls `execve`. The new program runs, and its parent hears of no stop.
    AnExecForgetsTheStop => [
        "carrick-guest-linux stops::many::a_stop_beside_an_execve" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_stop_beside_an_execve" says "a thread sleeps for ever"];
    /// A thread takes its alert where it can't stand, and goes back to its program without it. So its process never stands.
    AnAlertForTheHaltIsLost => [
        "carrick-guest-linux stops::many::a_stop_beside_a_wait_for_a_turn" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_stop_beside_a_wait_for_a_turn" says "a thread sleeps for ever",
        "carrick-guest-linux stops::many::a_stop_beside_a_fork_that_begins_again" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_stop_beside_a_fork_that_begins_again" says "a thread sleeps for ever"];
    /// A stop signal that stops nobody ends the walk of a SIGCONT. Those behind that place stand for ever.
    AnySignalEndsTheWalk => [
        "carrick-guest-linux stops::many::a_signal_beside_the_end_of_a_stop" says "a thread sleeps for ever",
        "carrick-guest-linux stops::ships::a_signal_beside_the_end_of_a_stop" says "a thread sleeps for ever"];
    /// `SA_NOCLDSTOP` changes nothing.
    EveryStopIsHeard => [
        "carrick-guest-linux family::tests::a_parent_hears_of_a_stop_once" says "SIGCHLD for a stop"];
    /// A thread that has to stand runs a handler first.
    ASignalComesBeforeTheHalt => [
        "carrick-guest-linux signal::state::tests::a_halt_comes_before_everything" says "a handler runs, and its process has to stand"];
    /// A thread comes while its process stands, and nobody tells it. So it runs.
    ANewThreadMissesTheStop => [
        "carrick-guest-linux stops::many::a_thread_comes_during_a_stop" says "a new thread runs, and its process has to stand",
        "carrick-guest-linux stops::ships::a_thread_comes_during_a_stop" says "a new thread runs, and its process has to stand"];
    /// A process has to stand in the middle of its fork, and makes the child all the same.
    AForkRunsOnInAHalt => [
        "carrick-guest-linux signal::state::tests::a_halt_comes_before_everything" says "a fork, and its process has to stand"];
    /// Nobody asks how many wait already.
    NobodysQueueIsFull => ["carrick-guest-linux signal::state::tests::a_full_queue_says_so" says "a third one waits beside two"];
    /// Too many wait, and whoever sends one more hears that all is well.
    AFullQueueSaysNothing => ["carrick-guest-linux signal::state::tests::a_full_queue_says_so" says "a third one waits beside two"];
    /// A signal has gone, and still counts as one that waits.
    APlaceNeverComesBack => [
        "carrick-guest-linux signal::state::tests::a_full_queue_says_so" says "one has gone, and its place is taken",
        "carrick-guest-linux signal::state::tests::what_sigcont_takes_back_leaves_its_place" says "it has gone, and still counts",
        "carrick-guest-linux signal::state::tests::what_is_ignored_leaves_its_place" says "it has gone, and still counts",
        "carrick-guest-linux signal::state::tests::what_goes_with_a_thread_leaves_its_place" says "it has gone, and still counts"];
    /// A stop came with a value, and a SIGCONT since has made it void. It has gone, and its place still counts.
    AVoidStopKeepsItsPlace => ["carrick-guest-linux signal::state::tests::a_void_stop_leaves_its_place" says "it has gone, and still counts"];
    /// The same with one that has stopped its process.
    ATakenStopKeepsItsPlace => ["carrick-guest-linux signal::state::tests::a_stop_that_is_taken_leaves_its_place" says "it has gone, and still counts"];
    /// The same with one that was for a single thread.
    AThreadsOwnStopKeepsItsPlace => ["carrick-guest-linux signal::state::tests::a_stop_that_is_taken_leaves_its_place" says "it has gone, and still counts"];
    /// A void stop goes, and whatever else a program has said to this thread goes with it.
    AVoidStopTakesAllAlong => ["carrick-guest-linux signal::state::tests::a_void_stop_leaves_the_others" says "another signal has gone with the stop"];
    /// There is no memory for a signal to one thread. It's lost, and its sender hears that all is well.
    OneThreadsSignalIsLostUnsaid => ["carrick-guest-linux family::tests::a_signal_to_one_thread_without_memory" says "how many times a sender hears that there is no memory"];
    /// A thread has taken a signal for its handler, and its process has to stand before that runs. The handler runs all the same.
    ATakenSignalRunsBeforeTheHalt => ["carrick-guest-linux signal::state::tests::a_taken_signal_outlasts_a_halt" says "a handler runs, and its process has to stand"];
    /// The same, and once the process goes on, nobody knows of that signal any more.
    AHaltForgetsATakenSignal => ["carrick-guest-linux signal::state::tests::a_taken_signal_outlasts_a_halt" says "its handler runs as the process goes on"];
    /// A thread has seen a stop, and another one has set a handler for it since. The process stops all the same.
    AStopIgnoresALaterHandler => ["carrick-guest-linux signal::state::tests::a_stop_that_has_a_handler_by_now_stops_nobody" says "it has a handler by now, and a thread has to stand"];
    /// Two threads have each seen a stop, and the second one begins a halt although one is on.
    TheSecondStopBeginsToo => ["carrick-guest-linux signal::state::tests::two_stops_are_one_halt" says "it was off a moment ago"];
    /// A thread has seen a stop, and SIGCONT has taken it back since. The thread stops the process all the same, and nobody lets it go on.
    AStopIsntLookedForAgain => ["carrick-guest-linux signal::state::tests::a_stop_that_is_gone_again_stops_nobody" says "SIGCONT came first, and a thread has to stand"];
    /// Two threads want a signal at their parent's end. The first one ends a halt, and the second one comes in the same hold. So nobody hears that the
    /// process goes on.
    TheNextSignalHidesTheNews => ["carrick-guest-linux family::tests::a_new_parent_hears_of_sigcont_at_the_old_ones_end" says "what a new parent hears, with 2 threads"];
    /// SIGCONT comes at a parent's end, and only in a later hold, because there are many threads to ask. The new parent doesn't hear of that.
    ALaterHoldTellsNoParent => ["carrick-guest-linux family::tests::a_new_parent_hears_of_sigcont_at_the_old_ones_end" says "what a new parent hears, with 130 threads"];
    /// SIGCONT is for one thread of many, and has to take the stops out of all of them first. Nobody finishes that, so it never waits for that thread.
    OneThreadsWalkIsForgotten => ["carrick-guest-linux family::tests::sigcont_says_something_to_one_of_many_threads" says "SIGCONT waits for one thread, and says what it said"];
    /// The same, and what it said is lost on the way.
    OneThreadsWalkForgetsWhatWasSaid => ["carrick-guest-linux family::tests::sigcont_says_something_to_one_of_many_threads" says "SIGCONT waits for one thread, and says what it said"];
    /// SIGCONT comes with a value, and has to ask more threads than one hold can. Once it waits, what it said is lost.
    AWalkForgetsWhatWasSaid => ["carrick-guest-linux family::tests::sigcont_says_something_to_many_threads" says "what SIGCONT said"];
    /// What waits no more keeps its memory, and the next one takes some of its own. So a process that never takes a signal needs more and more.
    WhatIsGonePilesUp => ["carrick-guest-linux signal::state::tests::what_is_gone_makes_room_for_the_next" says "they pile up"];
    /// There is no memory for a real-time signal from `tkill`. It waits like a standard one, so two are one, and both calls say that all is well.
    NobodyHearsThatATkillIsLost => ["carrick-guest-linux signal::state::tests::tkill_says_that_there_is_no_memory" says "one is lost, and nobody hears it"];
    /// Two real-time signals of one number are one, as two standard ones are.
    RealTimeSignalsMerge => ["carrick-ladder cases_that_run_already_n_z" says "rt_sigqueueinfo-queue: not as on Linux"];
    /// A program tells another one that the kernel has sent a signal.
    AnybodyMaySayItWasTheKernel => ["carrick-ladder cases_that_run_already_n_z" says "rt_sigqueueinfo: not as on Linux"];
}
