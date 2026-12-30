//! What can go wrong in `about.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program allows itself so many seconds of CPU time. The limit is written down, and it may go on for ever.
    ALimitOnTimeIsForgotten => ["carrick-ladder work::a_soft_limit_and_then_the_hard_one" says "at the soft limit"];
    /// SIGXCPU comes at the soft limit, and that stays where it was. So it comes again and again.
    ASoftLimitStays => ["carrick-ladder work::a_soft_limit_and_then_the_hard_one" says "it has ended before it was a second later"];
    /// At its hard limit a process hears SIGXCPU once more, and goes on.
    AHardLimitOnlyWarns => ["carrick-ladder work::a_soft_limit_and_then_the_hard_one" says "how it ended"];
    /// SIGKILL comes from the limit as from `kill`, and that does nothing to process 1.
    ProcessOneHasNoHardLimit => ["carrick-ladder work::a_soft_limit_and_then_the_hard_one" says "how it ended"];
    /// A limit that is over rings again before the program gets any further. The kernel does nothing else until the limit is ahead again.
    ALimitRingsWithoutABreak => ["carrick-ladder work::a_limit_that_is_over_catches_up" says "one CPU should be at"];
    /// A child has its parent's limit on CPU time, and nobody rings for it.
    AChildsLimitIsOnlyWritten => ["carrick-ladder work::a_child_has_its_limit_from_the_start" says "at the child's limit"];
    /// A program sets how many descriptors it may have, and hears that back, but `dup` and `poll` go by the first limit.
    DescriptorsKeepTheFirstLimit => ["carrick-ladder a_limit_on_descriptors_holds"
        says "carrick's answers to",
        "carrick-ladder holds::a_thread_goes_by_the_limit_that_another_one_has_set"
        says "a thread goes by the limit that another one has set"];
    /// Whoever wants to know a limit waits for every CPU that has the kernel's lock, though nobody else changes that process.
    ALimitIsReadWithTheKernelsLock => [
        "carrick-ladder holds::whoever_goes_by_the_limit_on_open_files_takes_no_lock_for_it"
        says "how often `open` takes the kernel's lock"];
    /// A call looks at a limit in one hold and writes it in another. Another thread has lowered it in between, and it goes up again.
    ALimitIsWrittenInAHoldOfItsOwn => ["carrick-ladder holds::a_hard_limit_never_goes_up_again"
        says "a hard limit has gone up again"];
    /// A call looks at a limit and writes it in two holds behind the stop. A test that stops before the look doesn't notice.
    ALimitIsSplitBehindTheStop => ["carrick-ladder holds::a_limit_is_read_or_set_in_one_hold"
        says "how many spinlocks `setrlimit` takes"];
    /// A program can lower how many descriptors it may have, but more than 1,024 are never open.
    NobodyOpensMoreThanAtFirst => ["carrick-ladder every_listed_program_ran" says "manyfiles: OutputMismatch"];
    /// A child gets the limits of a new program, and not those of its parent.
    AChildHasTheFirstLimits => [
        "carrick-ladder a_child_has_a_copy_of_what_its_parent_said" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "prlimit64: not as on Linux"];
    /// A child has its parent's limits, but for the one on locked memory, which is a new program's.
    AChildHasOneFirstLimit => ["carrick-ladder a_child_has_every_limit_of_its_parent"
        says "how the parent ended"];
    /// A child has its parent's robust list, as if it had set one itself.
    AChildHasItsParentsRobustList => [
        "carrick-ladder a_child_has_a_copy_of_what_its_parent_said" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "robust_list: not as on Linux"];
    /// A new program has a robust list, where the old one had it.
    ARobustListStays => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A new program is called as the old one was.
    ANewProgramKeepsTheOldName => ["carrick-guest-linux chain::tests::a_new_program_has_a_name_of_its_own" says "is called"];
    /// A child has no name until it gives itself one.
    AChildHasNoName => ["carrick-ladder programs_from_the_manuals" says "prctl: not as on Linux"];
    /// A process leaves no core file, and another one hears all the same where its robust list is.
    EverybodyMayLook => ["carrick-ladder programs_from_the_manuals" says "robust_list-others: not as on Linux"];
    /// It doesn't hear that of itself either, if it asks by its number.
    ItsNumberIsAnother => ["carrick-ladder programs_from_the_manuals" says "robust_list-others: not as on Linux"];
    /// A process that may not leave a core file has a child that may.
    EveryChildMayLeaveACore => ["carrick-ladder programs_from_the_manuals" says "dumpable: not as on Linux"];
    /// A process lends its memory, and the child still speaks only for itself about core files and new code.
    ALentMemoryHasItsOwnWord => ["carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// A child with a copy of the memory speaks for its parent too.
    ACopyHasItsParentsWord => ["carrick-ladder programs_from_the_manuals" says "dumpable: not as on Linux"];
    /// A child leaves a memory that it had from its parent, and what is said of that changes too.
    AnExecveSpeaksForTheOldMemory => ["carrick-ladder programs_from_the_manuals" says "new_code: not as on Linux"];
    /// A child has ended in its parent's memory. What that says later still changes whether others may look at the dead one.
    TheDeadFollowTheirMemory => ["carrick-ladder programs_from_the_manuals" says "vforks-others: not as on Linux"];
    /// A child has ended, and its parent still hears where its robust list was.
    TheDeadKeepTheirList => ["carrick-ladder a_call_about_a_relative_finds_it" says "how the parent ended"];
    /// It becomes another program, and that one may not either.
    ANewProgramLeavesNoCore => ["carrick-ladder programs_from_the_manuals" says "dumpable: not as on Linux"];
    /// A container's first program can't get new rights, though it has never said so.
    NobodyEverGetsNewRights => ["carrick-ladder a_program_may_get_new_rights_at_first" says "how the parent ended"];
    /// A process says that no program gives it new rights, and its child may get some.
    AChildMayGetNewRights => ["carrick-ladder programs_from_the_manuals" says "no_new_privs: not as on Linux"];
    /// It becomes another program, and that one may.
    ANewProgramMayGetNewRights => ["carrick-ladder programs_from_the_manuals" says "no_new_privs: not as on Linux"];
    /// A program has said that it leaves no core file, and one is counted that nobody writes.
    ACoreThatNobodyWants => ["carrick-ladder a_core_that_nobody_writes_is_counted" says "cores were counted"];
    /// `execve` reads `OfTheMemory` once before checking MDWE and again when committing the new program's memory rules.
    TheRuleIsReadTwice => ["carrick-ladder vfork::an_execve_reads_the_mdwe_rule_once"
        says "the RWX program ran with PR_GET_MDWE set"];
    /// `OfTheMemory::for_a_child` copies `Said` verbatim instead of applying `ItsMemory::copied()`, so `PR_MDWE_NO_INHERIT` leaks into the child.
    CopyMemoryIgnoresNoInherit => ["carrick-ladder shared::mdwe_no_inherit_is_cleared_on_fork"
        says "PR_MDWE_NO_INHERIT leaked across fork"];
    /// Whoever wants orphans has a child, and that wants them too.
    AChildGetsOrphansToo => [
        "carrick-ladder programs_from_the_manuals" says "more have stopped wanting orphans"];
    /// A new thread has no name until it gives itself one.
    AThreadHasNoName => ["carrick-ladder threads::thread_own_settings_are_per_thread"
        says "every per-thread prctl setting stayed per-thread"];
    /// A thread says that no program gives it new rights, and a thread it spawns may get some.
    AThreadMayGetNewRights => ["carrick-ladder threads::thread_own_settings_are_per_thread"
        says "every per-thread prctl setting stayed per-thread"];
}
