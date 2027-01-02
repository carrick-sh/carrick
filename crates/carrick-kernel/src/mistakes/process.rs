//! What can go wrong in `process.rs`, and who notices.
carrick_wire::mistakes! {
    /// What a thread's role has dropped is still there when its process's role ends, and so is the program's memory.
    ThreadsErrandsWait => ["carrick-ladder a_process_ends_in_order" says "left: 13924"];
    /// A process is over, and its space isn't.
    ProcessKeepsItsSpace => ["carrick-ladder a_process_ends_in_order"
        says "LEAVE: a space goes, and a program still has it"];
    /// A process becomes another program, and how much memory it had before is forgotten.
    AnExecForgetsThePeak => ["carrick-ladder a_process_keeps_its_peak" says "the most pages after an exec"];
    /// A process ends, and nobody knows any more how much memory it had.
    AnEndForgetsThePeak => ["carrick-ladder a_process_keeps_its_peak"
        says "the most pages of a process that has ended"];
    /// Somebody sees that a process is closed, and its role hasn't ended.
    ClosedBeforeItsRoleEnds => ["carrick-ladder a_process_ends_in_order" says "it was closed after"];
    /// Somebody sees that a process is closed, and what its role has dropped is still there.
    ClosedBesideErrands => ["carrick-ladder a_process_ends_in_order" says "it was closed after"];
    /// A process is killed, and its thread never hears of it.
    KillTellsNobody => [
        "carrick-ladder a_kill_ends_a_program"
            says "a process ends, and its thread hasn't heard of it",
        "carrick-kernel model::forks::ships::the_end_and_a_kill"
            says "a process ends, and its thread goes on",
        "carrick-kernel model::forks::ships::the_first_one_leaves_beside_a_kill"
            says "a process ends, and its thread goes on"];
    /// The first process of a container is killed, and nobody ends the others. Its child has yet to make its first step, and
    /// makes it.
    AKilledFirstEndsNobody => [
        "carrick-ladder a_parent_killed_before_the_commit_has_no_child"
            says "every thread sleeps, and the row isn't over",
        "carrick-kernel model::forks::many::a_killed_first_one_goes_before_its_child_begins"
            says "1 children, and so many made a step",
        "carrick-kernel model::forks::ships::a_killed_first_one_goes_before_its_child_begins"
            says "1 children, and so many made a step"];
    /// Two want to end a process, and the second one says how it has ended.
    TheSecondEndWins => [
        "carrick-ladder the_first_to_end_a_process_wins"
            says "the first one to end it hasn't won",
        "carrick-ladder a_kill_meets_a_programs_own_end"
            says "the first one to end it hasn't won",
        "carrick-ladder the_first_deadly_signal_counts"
            says "nobody has come to place"];
    /// A program is killed in a call, goes on there and exits. Its own word counts, and not that of whoever has killed it.
    AnExitOverridesAKill => ["carrick-ladder the_first_to_end_a_process_wins"
        says "the first one to end it hasn't won"];
    /// The same, but only if there was no memory for it. So nobody hears of that.
    AnExitHidesThatMemoryRanOut => ["carrick-ladder the_first_to_end_a_process_wins"
        says "the first one to end it hasn't won"];
    /// A load fails, and its process doesn't end.
    FailedLoadStaysOpen => [
        "carrick-ladder a_load_that_fails_ends_the_process"
            says "LEAVE: the last thread left a process that hadn't ended",
        "carrick-ladder a_kill_meets_a_programs_own_end"
            says "LEAVE: the last thread left a process that hadn't ended"];
    /// A program is killed while it loads, and the host hears what the personality has made of that.
    LoadHidesTheKill => ["carrick-ladder a_stuck_load_can_be_killed" says "NotStarted(BadProgram)"];
    /// A program is killed before it has loaded, and whoever waits for that never hears.
    AKilledLoadSaysNothing => ["carrick-kernel model::inside::ships::the_child_is_killed" says "a thread sleeps for ever"];
    /// A child that was killed before it had loaded has no last word with its role.
    AKilledChildSkipsItsRolesEnd => [
        "carrick-ladder an_inside_launch_ends_once" says "a kill in the load",
        "carrick-ladder an_inside_launch_outlives_its_maker" says "and goes with the first process"];
    /// Whoever waits for a load that fails goes on while the process still has all that it had.
    AFailedLoadIsntGoneYet => ["carrick-kernel model::inside::ships::the_load_fails" says "its load has failed, and it hasn't closed yet"];
    /// `Stop` ends the first program, and forgets the others.
    StopEndsOneProgram => ["carrick-ladder stop_ends_everything_and_halts"
        says "LEAVE: the machine is over, and a program isn't"];
    /// `Stop` ends every program first, and one that comes just after that still starts.
    ClosesAfterTheWalk => ["carrick-ladder a_child_comes_while_programs_are_ended"
        says "LEAVE: the machine is over, and a program isn't"];
    /// A program is killed just before it becomes another one, and becomes it all the same.
    NarrowForgetsAKill => ["carrick-kernel model::execs::ships::a_kill"
        says "LEAVE: the last thread left a process that hadn't ended"];
    /// A program is killed while it becomes another, after it was asked for the last time. The other one runs.
    ReopenForgetsAKill => [
        "carrick-kernel model::execs::ships::the_end_of_the_container" says "LEAVE: the last thread left a process that hadn't ended",
        "carrick-ladder a_kill_beside_a_commit" says "LEAVE: the last thread left a process that hadn't ended"];
    /// The same, and nobody even writes it down.
    AnExecCantBeKilled => [
        "carrick-kernel model::execs::ships::a_kill" says "a process was ended, and its thread hasn't heard of it",
        "carrick-ladder a_kill_beside_a_commit" says "the program of a killed exec runs"];
    /// A process becomes another program, and seems to end. So its parent wouldn't hear what it does meanwhile.
    AnExecIsAnEnd => [
        "carrick-kernel model::execs::ships::a_kill" says "a process ends, and nobody has ended it"];
    /// A space outlives its last program because a CPU still has it, and nobody can tell. So an exact count of copies is wrong now and then.
    NobodyCountsASpaceThatStays => ["carrick-ladder a_space_stays_until_its_cpu_goes_on" says "spaces that have stayed",
        "carrick-ladder a_space_stays_where_a_slice_has_ended" says "the brother's space has stayed"];
    /// The same, but only if the last program has become another one.
    AnExecCountsNoSpaceThatStays => ["carrick-ladder an_old_space_stays_until_its_cpu_goes_on" says "spaces that have stayed"];
    /// Each program's end counts as if its space had stayed. So any copy too many would be excused.
    EachSpaceStays => ["carrick-ladder a_space_stays_until_its_cpu_goes_on" says "spaces that have stayed"];
    /// A program is another one now, and the old one's memory stays.
    AnOldSpaceIsKept => [
        "carrick-kernel model::execs::ships::a_kill_at_any_time" says "what is out",
        "carrick-ladder a_program_changes_2000_times" says "frames, pieces and stacks that are out",
        "carrick-ladder an_old_space_goes_from_every_cpu" says "the old space stays, and only a CPU has it",
        "carrick-ladder nothing_is_left_after_two_thousand_children"
            says "what a process has after 1000 children, on 1 CPUs (exec)",
        "carrick-ladder nothing_is_left_of_two_thousand_old_programs" says "often: not as on Linux"];
    /// A child ends in its parent's memory, and doesn't give it back. The parent sleeps for ever.
    AnExitKeepsTheLoan => [
        "carrick-kernel model::lends::many::a_child_leaves" says "a thread sleeps for ever",
        "carrick-ladder vfork::a_vfork_has_its_parents_memory" says "how the parent ended"];
    /// The same when it becomes another program.
    AnExecKeepsTheLoan => [
        "carrick-kernel model::lends::ships::a_child_becomes_another" says "a thread sleeps for ever",
        "carrick-kernel model::lends::ships::a_copy_becomes_another" says "a thread sleeps for ever",
        "carrick-ladder vfork::an_execve_gives_the_memory_back"
            says "the new program and its parent run beside each other"];
    /// A child gives its parent's space back only with its last thread, and the first one has left long before.
    ALoanGoesWithTheLastThread => [
        "carrick-kernel model::lends::ships::a_borrowers_first_thread_leaves" says "a thread sleeps for ever",
        "carrick-ladder vfork::a_borrowers_first_thread_leaves" says "who is where once one of them has left"];
    /// A child's first thread leaves, and says nothing of the loan that it still has.
    AThreadGoesWithItsLoan => ["carrick-ladder vfork::a_borrowers_first_thread_leaves"
        says "a thread went and kept its loan"];
    /// A child's second thread leaves, and the parent goes on beside the first one.
    AnyThreadGivesALoanBack => [
        "carrick-kernel model::lends::ships::a_borrowers_second_one_leaves"
            says "a parent goes on, and its child's first thread has its space",
        "carrick-ladder vfork::a_borrowers_second_one_leaves" says "who is where once one of them has left"];
    /// A parent goes on, and its child, which ends, still counts as one more program in its space. If the parent ends just then, the
    /// space isn't its own to take apart.
    ALoanGoesBeforeTheMemory => ["carrick-kernel model::lends::ships::a_child_leaves_beside_a_kill"
        says "a parent goes on, and its child still counts as one that has its space"];
    /// A child ends that has a copy of its parent's space. The parent goes on, and only then what the child had mapped goes.
    ALoanGoesBeforeTheDrain => ["carrick-kernel model::lends::ships::a_copy_leaves"
        says "a parent goes on, and what its child's mapping kept is still there"];
    /// The last program lets go of a space, and what was mapped there goes only with the last CPU that has it.
    WhatWasMappedStaysWithTheSpace => [
        "carrick-ladder a_space_stays_until_its_cpu_goes_on" says "while a CPU still has the child's space",
        "carrick-ladder a_space_stays_where_a_slice_has_ended" says "while a CPU still has the child's space",
        "carrick-ladder an_old_space_stays_until_its_cpu_goes_on" says "while a CPU still has the child's space",
        "carrick-ladder an_end_gives_its_pages_beside_a_cpu_that_has_the_space"
            says "whether the parent waits for a CPU that has its child's space",
        "carrick-ladder whoever_hears_of_an_end_may_run_its_file" says "how the parent ended"];
    /// A child that has its parent's space isn't counted as one more program there. So it's the last one as it ends, and then its parent
    /// is one too many.
    ABorrowerIsntCounted => [
        "carrick-ladder nothing_is_left_of_a_hundred_who_start_programs"
            says "a program lets go of a space twice",
        "carrick-ladder vfork::a_vfork_has_its_parents_memory_on_one_cpu"
            says "a program lets go of a space twice",
        "carrick-kernel model::lends::ships::two_run_in_one_space"
            says "a program lets go of a space twice",
        "carrick-ladder vfork::a_memory_outlives_whoever_made_the_child"
            says "a program lets go of a space twice",
        "carrick-ladder vfork::two_run_in_one_memory"
            says "a program lets go of a space twice"];
    /// A program becomes another one, and still counts as one that has its old space.
    AnOldSpaceStaysCounted => ["carrick-ladder vfork::an_execve_gives_the_memory_back"
        says "LEAVE: a space goes, and a program still has it"];
    /// Whoever has an old space drops it without a word, and a parent may wait for that.
    NobodyMissesARelease => ["carrick-ladder an_old_space_has_to_be_released"
        says "LEAVE: a space goes, and a program still has it"];
    /// A program has become another one, and its process could never have a second thread again.
    NobodyMissesAReopen => ["carrick-ladder a_process_has_to_be_reopened"
        says "failed: halt 0 (done="];
    /// A thread changes its process's space with a proof that another process has only one thread.
    AnyonesSoleWillDo => ["carrick-ladder a_sole_is_only_its_own_threads"
        says "failed: halt 0 (done="];
    /// The host hears that a program's outputs are closed, and in a second trip that it has ended.
    ItsOutputsRingAlone => ["carrick-ladder hello_makes_exactly_these_requests" says "trips to the host"];
    /// A thread on its way out leaves the bell to the next one, and that one doesn't know. So the host hears of a closed
    /// output whenever somebody rings for something else.
    NobodyRingsForWhoLeaves => [
        "carrick-guest-linux calls::a_closed_output_is_heard_beside_a_busy_program" says "nobody rings",
        "carrick-guest-linux calls::a_closed_output_is_heard_before_the_cpu_sleeps" says "nobody rings",
        "carrick-ladder a_childs_close_is_heard_while_its_parent_sleeps" says "nobody rings"];
    /// A thread makes another one, and the process has ended by then.
    AThreadJoinsAnEnd => ["carrick-kernel model::threads::ships::a_thread_joins_beside_an_end"
        says "a thread comes after its process has ended"];
    /// The same, but only if nobody has told the thread that makes it. An end tells a few at once, so there may be some who don't know yet.
    AnUntoldMakerGoesOn => [
        "carrick-kernel model::threads::ships::a_thread_joins_beside_a_siblings_end"
            says "a thread goes on as before, and its sibling has ended the process",
        "carrick-kernel model::forks::ships::a_siblings_end"
            says "a thread goes on as before, and its sibling has ended the process"];
    /// Two threads leave at the same moment, and each sees that the other one is still there. So nobody ends the process.
    NobodyIsTheLast => ["carrick-kernel model::threads::ships::two_last_ones"
        says "all threads have gone, and the process hasn't ended"];
    /// The first thread that leaves takes all with it that the process has.
    EverybodyIsTheLast => ["carrick-kernel model::threads::ships::two_last_ones"
        says "LEAVE: the last thread left a process that hadn't ended"];
    /// An end tells only a few threads, and nobody tells the others.
    WhoLeavesTellsNobody => [
        "carrick-kernel model::threads::ships::an_end_in_portions"
            says "a process ends, and its thread goes on",
        "carrick-ladder threads::each_one_is_told"
            says "a process ends, and its thread hasn't heard of it"];
    /// A thread ends its process, and nobody has told it by the time it goes back to its program.
    WhoeverEndsItGoesOn => ["carrick-kernel model::threads::ships::an_end_in_portions"
        says "a process was ended, and its thread hasn't heard of it"];
    /// The last thread leaves by itself, and what it says counts, though somebody has ended the process before.
    APlainEndWins => ["carrick-kernel model::threads::ships::the_last_one_and_an_end"
        says "how it ended   left: End { how: Exited, code: 2 }"];
    /// A process has ended by itself, its last thread is on its way out, and a kill still changes how it has ended.
    AKillComesTooLate => ["carrick-ladder a_kill_comes_after_the_last_farewell"
        says "it had ended before that"];
    /// The container looks for a process by the number of the thread that was its last. That may be another than its first.
    TheFirstNumberGoesWithItsThread => [
        "carrick-kernel model::threads::ships::two_last_ones"
        says "a process leaves a container that it isn't in",
        "carrick-ladder the_last_thread_says_how_its_process_has_ended"
        says "a process leaves a container that it isn't in"];
    /// A thread wants to be the only one, and the others never hear of it.
    NarrowTellsNobody => [
        "carrick-kernel model::threads::ships::a_thread_joins_beside_one_who_wants_to_be_alone"
            says "a thread sleeps for ever",
        "carrick-kernel model::forks::ships::a_sibling_that_wants_to_be_alone"
            says "a thread sleeps for ever",
        "carrick-ladder sleepers_hear_that_one_wants_to_be_alone"
            says "a thread wants to be alone, and another hasn't heard of it"];
    /// The idle check finds that the thread that wants to be alone hasn't heard that it has to go. It doesn't have to.
    TheLoneOneHasToGoToo => ["carrick-ladder one_who_goes_late_keeps_one_waiting_who_wants_to_be_alone"
        says "a thread wants to be alone, and another hasn't heard of it"];
    /// Two threads want to be alone, and the second takes the place of the first. Each of them has told the other to go.
    BothBecomeAlone => ["carrick-kernel model::threads::ships::two_want_to_be_alone"
        says "the last thread left a process that hadn't ended"];
    /// A thread is the only one, and others are still there.
    AloneTooSoon => [
        "carrick-kernel model::threads::ships::alone_beside_one_who_goes"
            says "a thread is alone, and another is still there",
        "carrick-kernel model::forks::ships::a_sibling_that_wants_to_be_alone"
            says "a thread is alone, and another is still there"];
    /// A child gives back what one thread has lent it, and all other threads of that one's process go on too.
    ALoanWakesTheProcess => ["carrick-kernel model::alone::ships::two_lend_at_once"
        says "a thread goes on, and its own child has the space"];
    /// A thread that has lent its memory is killed, and goes only once its child is through.
    ADeadLenderKeepsTheChild => ["carrick-ladder vfork::a_killed_parent_leaves_its_memory"
        says "nobody has come to place 1"];
    /// Somebody ends a process while one thread waits to be the only one. That one was left out before, and nobody tells it now.
    TheLoneOneIsForgotten => [
        "carrick-ladder execs::a_kill_at_each_step_of_an_exec"
            says "a process ends, and its thread hasn't heard of it",
        "carrick-kernel model::threads::ships::alone_and_a_kill"
            says "a thread sleeps for ever",
        "carrick-kernel model::threads::ships::alone_beside_an_end"
            says "a thread sleeps for ever"];
    /// Somebody tells all others at once that they have to go, however many they are, and every CPU waits for the lock meanwhile.
    AllHearInOneHold => [
        "carrick-ladder execs::the_holds_of_an_exec_are_short"
            says "LOCK: too many steps in one hold",
        "carrick-ladder threads::each_one_is_told"
            says "expected more than one portion hold"];
    /// Each hold tells one thread, as on the models' machine. Then a thread behind the first 16 is nothing special any more, and whatever
    /// a test wants of it shows nothing.
    OneHearsInEachHold => ["carrick-ladder threads::each_one_is_told" says "so many hear in one hold"];
    /// A thread was the only one, and its process may have others again. Nobody tells the thread any more that the process ends.
    AReopenedOneIsNeverTold => ["carrick-ladder a_thread_is_alone_and_makes_others_again"
        says "a process ends, and its thread hasn't heard of it"];
    /// A process is killed, and the last but one of its threads is never freed. A thread that leaves by itself is, and so is one whose
    /// process calls `exit_group`. So only the way with a kill shows this.
    AKilledThreadStays => [
        "carrick-ladder threads_leave_nothing::two_thousand_are_killed"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (kill)",
        "carrick-ladder another_container_ends_and_leaves_nothing"
            says "what is in use after a container beside another one, and before it, on 1 CPUs (waits, killed: true)"];
    /// A thread leaves a process that others still have, and the process keeps it as a piece of the heap for ever.
    ALeavingThreadStays => [
        "carrick-ladder threads_leave_nothing::two_thousand_return"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (return)",
        "carrick-ladder threads_leave_nothing::two_thousand_exit"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (exit)",
        "carrick-ladder threads_leave_nothing::two_thousand_exit_group"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (exit_group)",
        "carrick-ladder threads_leave_nothing::two_thousand_execve"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (execve)",
        "carrick-ladder threads_leave_nothing::two_thousand_execve_other"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (execve_other)",
        "carrick-ladder threads_leave_nothing::two_thousand_clone3"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (clone3)",
        "carrick-ladder threads_leave_nothing::two_thousand_robust"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (robust)",
        "carrick-ladder threads_leave_nothing::two_thousand_rseq"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (rseq)",
        "carrick-ladder another_container_ends_and_leaves_nothing"
            says "what is in use after a container beside another one, and before it, on 1 CPUs (waits, killed: false)",
        "carrick-ladder some_of_the_first_quarter" says "LEAVE: the machine is over, and a program isn't",
        "carrick-ladder a_hidden_thread_without_memory_never_was" says "pieces of the heap never came back",
        "carrick-ladder a_hidden_thread_comes_and_goes_2000_times" says "frames, pieces and stacks that are out"];
    /// A memory ends as a whole, and a program there goes on making children that have it too. Whoever ends it may never come to the last one.
    AChildJoinsAMemoryThatEnds => ["carrick-kernel model::ends::ships::a_child_comes_after_the_mark"
        says "a child joins a memory that ends"];
    /// Whoever ends a memory ends each program that it comes by.
    WhoeverIsThereEndsWithIt => ["carrick-kernel model::ends::ships::an_exec_out_of_a_memory_that_ends"
        says "it has another memory, and ends with its old one"];
    /// A thread was killed long ago, and stands in line for its last word. Its memory ends as a whole, and whoever ends that skips it.
    OnlyTheLivingHearAtOnce => ["carrick-kernel model::ends::ships::two_stay_for_their_last_words"
        says "a thread sleeps for ever"];
    /// The first few threads of a process hear that its memory ends, and nobody comes back for the others.
    OnlyTheFirstFewHearAtOnce => ["carrick-kernel model::ends::ships::two_stay_for_their_last_words"
        says "a thread sleeps for ever"];
    /// A thread has gone, and its stack in the kernel still counts.
    AStackCountsForEver => [
        "carrick-ladder uses::whoever_ends_uses_nothing_any_more" says "the thread has gone",
        "carrick-ladder an_inside_load_without_memory_says_so" says "what is left of it"];
    /// A program is launched, and its memory ends because there is none left. The host hears that somebody has killed it.
    ALaunchHidesWhyItEnded => ["carrick-ladder no_memory_for_a_launch_is_reported" says "NotStarted(Killed)"];
    /// The kernel's own thread that picks who ends never begins. So whoever finds no memory ends, however little it has.
    NobodyPicks => ["carrick-ladder ends::a_small_one_asks_and_a_large_one_ends"
        says "a child without memory is killed, and the first one hears so"];
    /// The kernel's own two threads begin at the same time. On one CPU one of them has to wait, so an alarm is set for the other, and rings
    /// long after both sleep.
    TheFirstBeginsBesideThePicker => ["carrick-ladder a_slice_ends_each_three_ms_and_never_alone"
        says "alone on its CPU arms no slice alarm"];
    /// Two threads have the first operation at once. Neither looks again in the hold that puts its hidden thread there.
    BothMakeAThread => [
        "carrick-kernel model::operations::many::two_first_ones_at_once" says "so many hidden threads has one program",
        "carrick-kernel model::operations::ships::two_first_ones_at_once" says "so many hidden threads has one program",
        "carrick-ladder two_threads_want_the_first_hidden_one" says "a process has two hidden threads"];
    /// The hidden thread counts like any other. So the last thread of the program is never the last one that stays.
    TheThreadIsAmongThoseThatStay => [
        "carrick-kernel model::operations::many::the_program_ends_beside_the_copy" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_program_ends_beside_the_copy" says "a thread sleeps for ever",
        "carrick-kernel model::operations::many::the_program_ends_as_a_page_is_awaited" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_program_ends_as_a_page_is_awaited" says "a thread sleeps for ever",
        "carrick-ladder a_hidden_thread_goes_after_the_last_one" says "every thread sleeps, and the row isn't over"];
    /// The last thread of the program goes, and its hidden one sleeps on.
    NobodyTellsTheHiddenOne => [
        "carrick-kernel model::operations::many::the_last_thread_goes_as_it_sleeps" says "a thread sleeps for ever",
        "carrick-kernel model::operations::ships::the_last_thread_goes_as_it_sleeps" says "a thread sleeps for ever",
        "carrick-ladder a_hidden_thread_goes_after_the_last_one" says "a program's last thread has gone, and the hidden one hasn't heard of it"];
    /// The hidden thread leaves, and its place in the record of the process still names it. The next program finds it there.
    TheOldPlaceStays => [
        "carrick-kernel model::operations::many::an_exec_and_a_new_first_one" says "LEAVE: a process names a hidden thread that has gone",
        "carrick-kernel model::operations::ships::an_exec_and_a_new_first_one" says "LEAVE: a process names a hidden thread that has gone",
        "carrick-ladder an_exec_ends_a_hidden_thread" says "LEAVE: a process names a hidden thread that has gone",
        "carrick-ladder an_exec_ends_all_operations" says "LEAVE: a process names a hidden thread that has gone"];
    /// A program's last thread goes over the list of threads to find a hidden one, also where there is none.
    TheLastOneLooksForAHiddenOne => ["carrick-kernel model::hidden::ships::a_program_without_one_pays_nothing"
        says "steps as the last thread goes"];
    /// A thread has gone, and its container counts it for ever.
    AnEndedThreadStaysCounted => ["carrick-ladder a_record_that_somebody_has_takes_no_place" says "somebody has an ended thread's record"];
    /// A process has ended, and its container counts it until nobody in the kernel has its record any more.
    AProcessCountsWithItsRecord => [
        "carrick-ladder a_record_that_somebody_has_takes_no_place" says "somebody has an ended process's record",
        "carrick-ladder a_personality_may_keep_a_place" says "it has been given none"];
    /// A thread leaves, and its personality is told that it has no place in the container. So that one stays taken until the thread has retired.
    AThreadTakesNoPlaceAlong => ["carrick-ladder a_personality_may_keep_a_place" says "a thread has been given none"];
    /// A program's hidden thread counts as one more thread of it.
    AHiddenThreadCounts => ["carrick-ladder a_hidden_thread_takes_no_place" says "beside a hidden thread"];
    /// A program's second thread does an `exec`. It's the process from then on, and counts as that and as a second thread.
    AnExecCountsTwice => ["carrick-ladder a_second_thread_that_is_alone_takes_one_place" says "the second thread is the process now"];
}
