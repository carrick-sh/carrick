//! What can go wrong in `thread.rs`, and who notices.
carrick_wire::mistakes! {
    /// There is no thread for a new process after all, or it may not run. The stack that it had is lost.
    UnusedStackIsLost => [
        "carrick-ladder a_stop_before_a_child_has_a_thread"
            says "STACK: the threads don't have the stacks that are out",
        "carrick-kernel model::forks::ships::a_kill_of_the_parent"
            says "what is out",
        "carrick-ladder an_inside_launch_without_memory_leaves_nothing" says "a spare stack is still there"];
    /// A thread is made, and never comes into the run queue.
    NewThreadIsntQueued => [
        "carrick-ladder a_thread_is_whole_on_the_next_cpu"
            says "a thread could run, and nobody has queued it",
        "carrick-kernel model::forks::ships::a_kill_of_the_parent"
            says "a thread could run, and nobody has queued it"];
    /// The CPU that a process has left still has its space.
    CpuKeepsADeadSpace => ["carrick-ladder a_process_ends_in_order" says "left: 12394"];
    /// The same, but only if the machine has more than one CPU. The kernel would count its own mistake then, and the count would excuse it.
    OnlyALoneCpuLetsGo => [
        "carrick-ladder a_space_stays_until_its_cpu_goes_on"
            says "LEAVE: the last program has let go of its space, and this CPU hasn't",
        "carrick-ladder a_fork_costs_exactly_this"
            says "LEAVE: the last program has let go of its space, and this CPU hasn't"];
    /// A process has another space, and the CPU that runs it still has the old one.
    OldSpaceStaysActive => [
        "carrick-kernel model::execs::ships::a_kill_at_any_time" says "a CPU runs a program, and has another space than the program's",
        "carrick-ladder a_program_becomes_another" says "a CPU runs a program, and has another space than the program's"];
    /// A new program can read what the last one on its CPU has computed.
    NewProgramSeesOldVectors => ["carrick-ladder a_program_keeps_its_registers"
        says "a program has another's registers: End { how: Exited, code: 3 }"];
    /// A personality gives its program a thread pointer as it loads, and the CPU forgets it before the program begins.
    TheResetComesAfterTheLoad => ["carrick-ladder a_load_sets_a_thread_pointer"
        says "a program begins without what its load has set"];
    /// A program loads, which may take long, and only then its role hears that there is one.
    LoadsBeforeItBegins => ["carrick-ladder a_program_that_loads_can_be_found"
        says "nobody knows of a program that loads"];
    /// A role looks at something before its program goes on, and sleeps meanwhile. The thread gets another CPU, and nobody looks again. The
    /// page of a thread's `rseq` record may be missing, and then it says another CPU.
    ComesBackOnlyOnce => ["carrick-ladder a_look_on_another_cpu_doesnt_count"
        says "its role looked on another CPU than its program ran on"];
    /// A thread sleeps until a page has come, and its role hears that it has made a call. So a sequence of rseq(2) goes on in the middle, and
    /// perhaps another thread has done the same one meanwhile.
    AFaultIsLikeACall => ["carrick-ladder a_fault_that_takes_the_cpu_is_no_call"
        says "behind a fault"];
    /// A CPU goes by an old entry now and then, and refuses what is allowed. That counts as an errand, so all later places of the thread have
    /// other names than in the last run, and whoever is sent there misses them.
    AnOldEntryIsAnErrand => ["carrick-ladder threads::an_old_entry_moves_no_name"
        says "the names of its places without memory"];
    /// A fault that brings a page is no errand either. So the call after it has the same name.
    NoFaultIsAnErrand => ["carrick-ladder threads::an_old_entry_moves_no_name"
        says "a fault that brings a page has lost its name"];
    /// Nobody hears of a program's fault, and it's back at the same instruction for ever.
    FaultEndsNobody => ["carrick-ladder a_fault_ends_only_its_program"
        says "a program computes that should have ended"] only_waits 1;
    /// A program touches a page that its file doesn't have, and hears that nothing is mapped there.
    TheEndIsAFault => ["carrick-guest-linux memory::tests::behind_the_end_is_sigbus" says "2 1 Load(268447744)"];
    /// There is no memory for a program's page, and the program hears that it has made a mistake.
    NoMemoryIsAFault => ["carrick-ladder no_memory_for_a_page_ends_the_program"
        says "how: Faulted"];
    /// There is no memory for a page of one process, and every other in its container ends with it.
    NoMemoryEndsTheContainer => ["carrick-ladder memory_may_run_out_anywhere"
        says "again at Fault: nobody has said that this may come of it"];
    /// There is no memory for a program's page, and it goes on without a word. It comes back to that page at once, and finds some.
    NoMemoryEndsNobody => ["carrick-ladder memory_may_run_out_anywhere"
        says "again at Fault: nobody has said that this may come of it"];
    /// Whoever ends for want of memory asks for some on its way out. It would stand in line behind those that wait for its end.
    AnEndTakesMemory => ["carrick-ladder one_cpu_is_enough_for_an_end"
        says "PAGE: a program that ends for want of memory asks for more"];
    /// Somebody else has ended the process first, and the kernel doesn't say that a want of memory came second.
    NobodySaysItCameSecond => ["carrick-ladder a_signal_may_come_before_the_end"
        says "nobody has said that this may come of it"];
    /// A thread waits for a time, and a program has taken its CPU. The alarm rings, and nobody looks why.
    ProgramHidesTheClock => [
        "carrick-ladder a_deadline_passes_while_a_program_runs"
            says "whoever is to end it still sleeps",
        "carrick-ladder a_call_sets_a_time"
            says "nobody has heard it: 1"] only_waits 1;
    /// A call has let an object go, and the program runs on before the object has heard it.
    CallsErrandsWait => ["carrick-ladder a_call_sets_a_time"
        says "PAGE: a CPU goes on, and memory is still on its way there"];
    /// A thread looks whether it has been killed, and only then does what its call has left to do.
    LooksBeforeItDrains => ["carrick-ladder a_call_ends_its_own_program"
        says "a killed program goes on"];
    /// A thread sees to an alert, and is killed meanwhile. Then it goes back to its program.
    EntersWithoutLookingAgain => ["carrick-ladder an_alert_reaches_a_program"
        says "a killed program goes on"];
    /// What a program was started with is never given back. That is a few strings since its file comes from an image, so it's the count
    /// at the end that shows it, and the memory lasts.
    APayloadIsKept => ["carrick-ladder nothing_is_left_after_two_thousand_programs" says "pieces: 4000"];
    /// A long loop in the kernel never lets anybody else have its CPU.
    LongLoopKeepsItsCpu => ["carrick-ladder a_long_loop_breathes"
        says "nobody else has had this CPU"];
    /// What it drops stays on this CPU's list until it's over.
    LongLoopKeepsErrands => ["carrick-ladder a_long_loop_breathes"
        says "what the loop has dropped is still there"];
    /// An alarm rings during a long loop, and its CPU hears that only afterwards.
    LongLoopMissesTheAlarm => ["carrick-ladder a_long_loop_breathes"
        says "a time has come, and the loop goes on without a look at the clock"];
    /// It goes on although its program has been killed.
    LongLoopIsDeaf => ["carrick-ladder a_long_loop_breathes"
        says "the loop of a killed program goes on"];
    /// Whoever goes over a program's memory in portions keeps the CPU until the end, and nobody can kill it meanwhile.
    PortionsNeverBreathe => [
        "carrick-ladder a_kill_ends_a_long_copy" says "it went on after the kill",
        "carrick-ladder a_kill_ends_a_long_poll_while_it_copies" says "it went on after the kill",
        "carrick-ladder a_kill_ends_a_long_poll_while_it_looks" says "it went on after the kill",
        "carrick-ladder a_kill_ends_a_long_poll_while_it_tells" says "it went on after the kill"];
    /// The vector registers and the thread pointer of a copy are those that the last program here has left.
    ChildSeesOldVectors => ["carrick-ladder a_copy_goes_on_where_it_was"
        says "how the copy left"];
    /// A child begins with its program, and only then looks whether it has been killed.
    ChildSkipsTheLook => [
        "carrick-ladder a_child_killed_before_its_first_step"
            says "a killed child runs its program",
        "carrick-kernel model::forks::ships::the_end_of_the_container"
            says "1 children, and so many made a step"];
    /// A personality changes its program's thread pointer, and the CPU never hears of it.
    ExtraIsOnlyLookedAt => ["carrick-ladder a_personality_changes_a_thread_pointer"
        says "how the program with another thread pointer left"];
    /// A command comes in the middle of a call. The kernel sees it on the way out, and the program goes on.
    CallsTakeTheInterrupt => ["carrick-ladder a_command_comes_in_the_middle_of_a_call"
        says "a command waits for a program that has called"];
    /// An interrupt was only for the CPU itself, as for a flush. The program leaves the CPU all the same.
    GivesWayForNothing => ["carrick-ladder a_switch_for_three_passes" says "switches for 2 * 9,999 passes"];
    /// The control thread goes behind all the programs that are ready.
    CommandsWaitTheirTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "the kernel sleeps, and wants no command"];
    /// The same, for a program that slept when it was killed.
    KilledSleeperWaitsItsTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "a command waits for programs that compute"];
    /// Whoever has waited for memory goes behind the programs that are ready, and perhaps others wait for it.
    MemoryComesBehindPrograms => ["carrick-ladder whoever_waited_for_memory_goes_on_first"
        says "a program ran before whoever had its memory"];
    /// Whoever has waited for memory once goes before all programs for ever.
    MemoryStaysInFront => ["carrick-ladder whoever_waited_for_memory_goes_on_first"
        says "it gives way, and no other program runs"];
    /// A thread that ends by itself takes its whole process with it.
    ExitEndsAll => ["carrick-ladder the_last_thread_says_how_its_process_has_ended"
        says "how the last one left"];
    /// Two threads leave, and the last one to be out says how the process has ended. It may have said farewell first, and the other one
    /// left only when it heard that.
    WhoGoesLastSaysHow => ["carrick-ladder the_last_thread_says_how_its_process_has_ended"
        says "how the last one left"];
    /// A thread is out of its process, and still has the memory. So another one is alone too soon.
    RetiresWithTheMemory => ["carrick-kernel model::threads::ships::alone_beside_one_who_goes"
        says "a thread is alone, and another still has its memory"];
    /// The end of a process clears the CPU's flag before giving way, so it keeps its CPU until all its files are closed.
    LastOutKeepsItsCpu => ["carrick-ladder threads::an_ending_process_gives_way_to_a_waiter"
        says "the waiter ran before the end was over"];
    /// A swap through the frame that comes too late says that it's done, so a leaving thread takes the lock for marked.
    ALostSwapSaysItsDone => ["carrick-kernel thread::tests::a_swap_that_comes_too_late_says_so" says "it says that it has swapped"];
    /// A program that was refused memory hears so again before anybody looks whether the page is there.
    ARefusedOneIsTurnedAway => ["carrick-ladder robust::a_refused_program_marks_what_is_there" says "a child without memory is killed, and the first one hears so"];
    /// A record that goes on in the next page is read only to the end of its first one.
    ARecordEndsWithItsPage => ["carrick-ladder robust::a_list_across_two_pages_takes_no_memory" says "a child without memory is killed, and the first one hears so"];
    /// A lock is marked through its page's frame, and nothing is written there.
    AMarkThroughTheFrameIsLost => ["carrick-ladder robust::a_mark_takes_no_memory_if_the_page_is_there" says "a child without memory is killed, and the first one hears so"];
    /// `WaitingAt::read` skips the second seqlock counter check, returning a torn mixture of two sleeps.
    WaitingAtSkipsSecondLook => [
        "carrick-kernel model::waiting::reader_never_sees_a_mixture_of_two_calls"
            says "reader saw a mixture of two sleeps",
        "carrick-kernel model::waiting::reader_never_sees_a_mixture_of_call_and_fault"
            says "reader saw a mixture of call and fault"];
    /// `WaitingAt::leave` omits the release fence after advancing `turn` to even.
    WaitingAtSkipsWriteFence => ["carrick-kernel model::waiting::reader_never_sees_a_mixture_of_two_calls"
        says "reader saw a mixture of two sleeps"];
    /// `WaitingAt::read` omits the acquire fence before re-reading `turn`.
    WaitingAtSkipsReadFence => ["carrick-kernel model::waiting::reader_never_sees_a_mixture_of_two_calls"
        says "reader saw a mixture of two sleeps"];
    /// `Thread::waiting_in` skips `is_waiting()`, showing the old call for a woken thread before it gets a CPU.
    WaitingInIgnoresIsWaiting => ["carrick-ladder cuts::a_woken_thread_says_running_in_proc_syscall"
        says "woken thread must say running before it gets a CPU"];
}
