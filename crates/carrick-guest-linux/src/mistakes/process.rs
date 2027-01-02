//! What can go wrong in `process.rs`, and who notices.
carrick_wire::mistakes! {
    /// A child is to have its parent's table of files, and gets a copy. Neither sees what the other one opens.
    ItsOwnCopyForWhoeverShares => ["carrick-ladder cases_that_run_already_n_r" says "one_table: not as on Linux"];
    /// A child of `fork` has its parent's table of files, and no copy. What it closes is closed for its parent too.
    AForkSharesTheTable => ["carrick-ladder cases_that_run_already_n_r" says "one_table: not as on Linux"];
    /// With more than one CPU, whoever makes a thread is queued twice for nothing. A thread's life takes at least one turn there and at
    /// most two, so these are the fewest that always show.
    AThreadTakesTwoMore => ["carrick-ladder a_threads_life_costs_exactly_this" says "in the machine's whole life, and"];
    /// A child has its number and all else that its family needs, and then the kernel has no memory for it. Nobody else gets that
    /// number again.
    FailedForkKeepsTheNumber => [
        "carrick-ladder a_fork_without_memory_is_refused" says "are out after a fork has failed",
        "carrick-ladder vfork::a_copy_without_memory_leaves_nobody_waiting"
            says "are out after a fork has failed"];
    /// There is no memory for a child, and whoever wanted it is ended.
    RefusedForkEndsItsCaller => ["carrick-ladder memory_may_run_out_anywhere"
        says "again at Clone: not as on Linux: OutputMismatch { detail: \"status expected Exited(0), got Signalled(9)"];
    /// A program hears that there is no memory for a child, and has one all the same.
    RefusedForkHasAChild => ["carrick-ladder memory_may_run_out_anywhere"
        says "again at Clone: there was no memory for a child, and here is one"];
    /// A wait needs memory of its own, and says so if there is none. No program expects that.
    WaitTakesMemory => ["carrick-ladder memory_may_run_out_anywhere"
        says "again at Wait4: nobody has said that this may come of it"];
    /// A parent's place for the status is bad, and the wait says all the same that it has written it.
    ABadPlaceIsForgotten => [
        "carrick-ladder a_status_without_a_place" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "half_there: not as on Linux"];
    /// glibc's `fork` wants the child to find its number in its own memory. The parent writes it, and so it's in the parent's.
    TheParentGetsTheNumber => [
        "carrick-ladder the_child_knows_its_number_first" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "forks_like_glibc: not as on Linux"];
    /// A child finds its number only after its first call. Whatever it does before that finds what its parent had there.
    TheChildWritesTooLate => [
        "carrick-ladder the_child_knows_its_number_first" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "forks_like_glibc: not as on Linux"];
    /// A child's number is to go where nothing is, and that ends the child. On Linux nobody hears of it.
    ABadPlaceEndsTheChild => [
        "carrick-ladder a_bad_place_is_no_error" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "forks_like_glibc: not as on Linux"];
    /// The same place in the parent's memory. The parent hears EFAULT, and has a child all the same.
    ABadPlaceRefusesTheFork => [
        "carrick-ladder a_bad_place_is_no_error" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "forks_like_glibc: not as on Linux"];
    /// `clone` is to tell a parent its child's number in its memory too, and doesn't.
    TheParentHearsNoNumber => [
        "carrick-ladder the_child_knows_its_number_first" says "how the parent ended",
        "carrick-ladder vfork::a_waiting_parent_has_the_number_of_a_copy" says "how the first one ended",
        "carrick-ladder vfork::both_find_the_numbers_in_one_memory" says "who runs beside whom",
        "carrick-ladder vfork::both_find_the_numbers_of_a_vfork" says "who runs beside whom",
        "carrick-ladder programs_from_the_manuals" says "forks_like_glibc: not as on Linux"];
    /// The child doesn't wait until its parent has the number. Whoever shares the parent's memory then finds none there.
    TheParentHearsTooLate => [
        "carrick-ladder a_parent_has_the_number_before_its_child_runs" says "the child runs before its number is there",
        "carrick-ladder vfork::a_number_is_of_somebody_in_this_memory" says "and nobody anywhere else",
        "carrick-ladder vfork::a_child_begins_though_its_lender_is_killed" says "and nobody anywhere else"];
    /// The parent has the number before there is a child for sure, and is killed between the two.
    ANumberOfNobody => [
        "carrick-ladder vfork::a_number_is_of_somebody_who_is_there"
            says "its parent finds a number, and nobody has it",
        "carrick-ladder vfork::a_number_is_of_somebody_in_this_memory"
            says "its parent finds a number, and nobody has it",
        "carrick-ladder vfork::a_child_begins_though_its_lender_is_killed"
            says "its parent finds a number, and nobody has it"];
    /// The number can't be written, and then the parent never says that its child may begin.
    ABadPlaceKeepsTheChild => [
        "carrick-ladder a_bad_place_is_no_error" says "how the parent ended"];
    /// A parent goes on beside its child in one memory, and on one stack.
    TheLenderGoesOn => [
        "carrick-ladder vfork::a_parent_sleeps_while_its_child_has_its_memory"
            says "a wait takes them in the order in which they came",
        "carrick-ladder clocks::a_cut_in_a_vfork" says "Switch: +"];
    /// `CLONE_VFORK` alone makes a child in its parent's memory.
    AVforkAloneShares => [
        "carrick-ladder vfork::a_parent_waits_for_a_copy" says "how the first one ended",
        "carrick-ladder cases_that_run_already_a_m" says "clone-lends: not as on Linux"];
    /// `CLONE_VM` alone makes a child that its parent waits for. No program that only waits for the child's end notices.
    VmAloneWaits => ["carrick-ladder vfork::two_run_in_one_memory" says "who runs beside whom"];
    /// A child is to have a thread pointer of its own, and has its parent's.
    AChildHasItsParentsThreadPointer => ["carrick-ladder cases_that_run_already_a_m"
        says "lent-register: not as on Linux"];
    /// A child in its parent's memory ends, and its number stays there. A parent that sleeps at it is never woken.
    ASharedNumberIsNeverCleared => [
        "carrick-ladder vfork::a_waiting_parent_finds_the_zero" says "who is where after",
        "carrick-ladder vfork::a_parent_is_woken_at_the_number" says "who is where after"];
    /// No program can have that thread pointer, and there is a child all the same. On arm64 any number will do.
    ARefusedPointerIsForgotten => ["carrick-ladder cases_that_run_already_a_m"
        says "lent-register: not as on Linux"] only_on "x86_64";
    /// There is no child because of its thread pointer, and its number is never free again.
    ARefusedPointerKeepsTheNumber => ["carrick-ladder nothing_is_left_after_two_thousand_clones"
        says "and what one has without any"] only_on "x86_64";
    /// A child is to have no handlers, and has its parent's.
    HandlersComeAlong => [
        "carrick-ladder cases_that_run_already_a_m" says "clone3-signals: not as on Linux",
        "carrick-ladder clone3::a_child_never_has_its_parents_handlers" says "the signal has ended the child"];
    /// A child's handlers go only once somebody can find it. A signal that comes before that is one for its parent's handler.
    TheHandlersGoAfterwards => ["carrick-ladder clone3::a_child_never_has_its_parents_handlers"
        says "the signal has ended the child"];
    /// A child is to have no handlers, and its parent loses its own.
    TheParentsHandlersGo => ["carrick-ladder cases_that_run_already_a_m" says "clone3-signals: not as on Linux"];
    /// A program with much memory can't make a child even in its own.
    AVforkPromisesTwice => ["carrick-ladder promises_are_kept_as_a_list_says"
        says "one of these has another answer"];
    /// Whoever has ended, its parent hears that it was process 1.
    EveryWaitSays1 => [
        "carrick-ladder a_storm_on_one_cpu_and_on_many" says "not how this one ended: 1",
        "carrick-ladder thousand" says "children that ended with their own code: 0"];
    /// A child asks for its parent's number, and hears that this is outside its container.
    NobodyHasAParent => [
        "carrick-ladder a_process_knows_who_it_is" says "what two processes hear",
        "carrick-ladder programs_from_the_manuals" says "getppid: not as on Linux"];
    /// A program lets others go first, and none of them does.
    AYieldKeepsTheCpu => ["carrick-ladder a_yield_costs_exactly_this" says "100 rounds of yield on 1 CPUs"];
    /// `clone` makes a child that sends nothing when it ends. Its parent's plain wait gets it all the same.
    EveryCloneIsAFork => [
        "carrick-ladder a_child_with_no_signals_number_sends_nothing" says "how the parent ended",
        "carrick-ladder a_child_that_doesnt_send_sigchld_is_as_on_linux" says "what carrick says",
        "carrick-ladder a_wait_sleeps_on_when_a_child_leaves_its_group" says "regroup: not as on Linux"];
    /// `setpgid` for somebody who is no child of the caller says EPERM, as if the group were wrong. Linux says ESRCH.
    AStrangerIsForbidden => ["carrick-ladder groups_and_sessions_as_on_linux" says "groups: not as on Linux"];
    /// `waitid` finds no child, and leaves the place for its news as it was. Linux writes zeros there.
    NoNewsNoZeros => ["carrick-ladder waits_say_what_linux_says" says "waits: not as on Linux"];
    /// A child has ended, and that ends its parent's wait. A signal has come to the parent just then, and nobody ever looks at it.
    AWaitForgetsTheSignal => ["carrick-ladder a_signal_comes_just_after_a_wait" says "how the parent ended"];
    /// `clone` has no memory for `CLONE_PARENT_SETTID`, ends its caller, and still answers the call.
    ADyingCloneStillAnswers => ["carrick-ladder a_clone_may_end_its_caller"
        says "nobody has said that this may come of it"];
    /// A new thread has the thread pointer of the one that has made it, though it asked for another.
    ASiblingHasItsMakersThreadPointer => ["carrick-ladder threads::a_thread_has_what_its_maker_gives_it"
        says "how the first thread ended"];
    /// A new thread runs before its number is where its maker wants it. So it may not find itself there.
    ANumberIsWrittenTooLate => ["carrick-ladder threads::a_thread_has_what_its_maker_gives_it"
        says "a thread runs before its number is there"];
    /// `gettid` says the process's number to each of its threads.
    EveryThreadHasTheProcessesNumber => ["carrick-ladder threads::a_thread_has_what_its_maker_gives_it"
        says "how the first thread ended"];
    /// A new thread has its number, and then the kernel has no memory for it. Nobody else gets that number again.
    FailedThreadKeepsTheNumber => ["carrick-ladder threads::a_clone_without_memory_is_refused"
        says "are out after a fork has failed"];
    /// `clone` for a thread always answers EAGAIN, so a program that can fall back to one thread still succeeds without making any.
    AThreadCloneSaysAgain => ["carrick-ladder threads::a_thread_has_what_its_maker_gives_it"
        says "a thread runs before its number is there"];
    /// `fork` copies `OfTheMemory` (`way_back` and `PR_SET_MDWE`) before taking `Space::change`, so a child can get new memory with the old word about it.
    ForkCopiesAboutBeforeChange => [
        "carrick-guest-linux memory::tests::fork_copies_way_back_with_memory"
            says "fork copied old way_back beside mremap",
        "carrick-ladder shared::fork_copies_mdwe_with_memory"
            says "fork copied mark without PR_SET_MDWE"];
    /// `fork` checks for pending signals after copying the memory, so fast handled signals make it start over each time.
    ForkChecksSignalsAfterMemory => [
        "carrick-ladder shared::signals_beside_a_fork"
            says "how often the memory was copied for one fork"];
    /// `fork` copies signal actions after copying the memory, so a child can get a sibling's new handler without the word written before it.
    ForkCopiesActionsAfterMemory => [
        "carrick-ladder shared::action_beside_a_fork"
            says "the child has the new action, and not the word before it"];
    /// The container has as many threads and processes as it may, and whoever wants a child hears that there is no memory.
    AFullContainerLacksMemoryForAChild => ["carrick-ladder a_linux_program_hears_that_it_has_too_many" says "how it ended"];
    /// A child has ended, nobody has waited for it, and its container already has room for another one.
    AnEndedChildHasNoPlace => ["carrick-ladder a_linux_program_hears_that_it_has_too_many" says "how it ended"];
    /// The same for whoever wants a thread.
    AFullContainerLacksMemoryForAThread => ["carrick-ladder a_linux_program_hears_that_it_has_too_many" says "how it ended"];
}
