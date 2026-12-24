//! What can go wrong in `start.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program sets a limit, nobody holds it, and nobody hears of that.
    ALimitThatNobodyHolds => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "carrick's answers to"];
    /// A program lowers another one's limit, and gets it itself.
    EverybodyIsTheCaller => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "carrick's answers to"];
    /// A program asks about a number that nobody has, and hears that carrick can't say.
    NobodyIsSomebody => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "carrick's answers to"];
    /// A program says that it leaves no core file, a signal ends it, and carrick admits that it hasn't written one.
    NoCoreIsCountedToo => ["carrick-ladder a_core_that_nobody_writes_is_counted" says "cores were counted"];
    /// A program says that it leaves no core file, and its child may leave one.
    AChildLeavesACore => ["carrick-ladder a_child_begins_as_its_parent_is" says "carrick's answers to"];
    /// A program says that it leaves no core file, and the next one in its process has said so too.
    ANewProgramLeavesNoCore => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep"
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
    /// A new program has a robust list, where the old one had it.
    ARobustListStays => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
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
