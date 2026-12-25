//! What can go wrong in `start.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program sets a limit, nobody holds it, and nobody hears of that.
    ALimitThatNobodyHolds => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "carrick's answers to"];
    /// A program lowers another one's limit, and gets it itself.
    EverybodyIsTheCaller => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "carrick's answers to"];
    /// A program sets how many descriptors it may have, and hears that back, but `dup` and `poll` go by the first limit.
    DescriptorsKeepTheFirstLimit => ["carrick-ladder a_limit_on_descriptors_holds"
        says "carrick's answers to"];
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
    /// A process that may not leave a core file has a child that may.
    EveryChildMayLeaveACore => ["carrick-ladder programs_from_the_manuals" says "dumpable: not as on Linux"];
    /// It becomes another program, and that one may not either.
    ANewProgramLeavesNoCore => ["carrick-ladder programs_from_the_manuals" says "dumpable: not as on Linux"];
    /// A program has said that it leaves no core file, and one is counted that nobody writes.
    ACoreThatNobodyWants => ["carrick-ladder a_core_that_nobody_writes_is_counted" says "cores were counted"];
    /// A program asks `prctl` for something that nobody has written, and nobody hears of that.
    AnotherOperationIsNoGap => [
        "carrick-guest-linux calls::another_operation_of_prctl_is_counted" says "gaps in carrick",
        "carrick-ladder cases_that_run_already" says "prctl: not as on Linux"];
    /// A new program has a robust list, where the old one had it.
    ARobustListStays => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A new program is called as the old one was.
    ANewProgramKeepsTheOldName => ["carrick-guest-linux chain::tests::a_new_program_has_a_name_of_its_own" says "is called"];
    /// A child has no name until it gives itself one.
    AChildHasNoName => ["carrick-ladder a_thread_is_called_as_on_linux" says "what `prctl` says of names"];
    /// A thread gives itself a short name, and what is behind that has to be there too. If it's a hole, that is EFAULT.
    ANameGoesOnBehindItsZero => ["carrick-guest-linux calls::a_name_ends_at_its_zero" says "left"];
    /// `arch_prctl` says that a thread pointer into the kernel's half is set, and it isn't.
    ABadPointerIsForgotten => [
        "carrick-ladder a_program_sets_its_thread_pointers" says "carrick's answers to",
        "carrick-ladder no_thread_pointer_is_behind_the_user_half" says "carrick's answers to"]
        only_on "x86_64";
    /// A long `getrandom` gives the same bytes again and again.
    EveryPieceIsTheSame => [
        "carrick-ladder on_carrick::a_buffer_full_of_random_bytes" says "the same 16 bytes twice",
        "carrick-ladder programs_from_the_manuals" says "getrandom: not as on Linux"];
    /// `getrandom` runs into a hole and says EFAULT, although the program has got the bytes before it.
    AHoleLosesTheCount => [
        "carrick-ladder random_bytes_stop_at_a_hole" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "getrandom: not as on Linux"];
    /// A long `getrandom` keeps its CPU to the end. So others wait, and it hears of a kill only then.
    RandomNeverBreathes => ["carrick-ladder a_kill_ends_a_long_getrandom" says "it went on to the end"];
}
