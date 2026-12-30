//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The walk through the tables takes a large page for a table, and goes on in what the page has.
    ALargePageIsATable => ["carrick-inspect space::tests::a_walk_finds_pages_of_each_size"
        says "a page of 0x200000 bytes"];
    /// On arm64 a program's address is looked up in the kernel's table. So it leads to a page of the kernel's.
    BothHalvesHaveOneTable => ["carrick-inspect space::tests::each_half_of_arm64_has_its_own_table"
        says "a program's address in the kernel's table"];
    /// Another kernel's file is taken for this one's. So every address gets the name of something else.
    AnyKernelsFileWillDo => ["carrick-inspect image::tests::another_kernels_file_is_refused" says "it has other code"];
    /// A stack without its innermost call. So whoever waits for a lock seems to be the one who called that.
    TheFirstCallIsLeftOut => ["carrick-ladder a_sleeping_thread_has_exactly_its_calls" says "exactly its calls"];
    /// A function that ends has taken its caller's registers back, and they are looked for on the stack all the same.
    APoppedRegisterIsLost => ["carrick-inspect unwind::tests::a_function_that_ends_gives_its_registers_back"
        says "its caller is found"];
    /// A place that a call comes back to is taken for the call itself. The two may be in different lines, or in different functions.
    TheNextLineIsNamed => ["carrick-inspect names::tests::a_call_belongs_to_whoever_made_it" says "who made the call"];
    /// A function is said to be in the file that one of its lines comes from. So one of the lock's own may look like whoever wants the lock.
    AFunctionIsWhereItsLineIs => ["carrick-ladder each_function_has_one_file" says "in which files one function is"] only_builds 4;
    /// A thread got a CPU while somebody read its stack. What he has is of two moments, and he shows it all the same.
    AThreadThatRanCounts => ["carrick-inspect threads::tests::a_stack_counts_only_if_nobody_was_on_it"
        says "a stack that somebody was on"];
    /// Another thread has come to the same place. Its stack is shown under the first one's number.
    WhoeverIsThereNowWillDo => ["carrick-inspect threads::tests::a_place_belongs_to_one_thread"
        says "somebody else's stack"];
    /// A stack is followed while its thread runs on it.
    ARunningThreadHasAStack => ["carrick-inspect threads::tests::each_state_has_its_own_word"
        says "a stack that is in use"];
    /// A stack counts if no turn has begun meanwhile, whoever it belongs to now.
    OnlyTheTurnsCount => ["carrick-inspect threads::tests::a_stack_counts_only_if_nobody_was_on_it"
        says "only the turns were compared"];
    /// A thread that only waits for a CPU is said to sleep.
    EverybodySleeps => ["carrick-inspect threads::tests::each_state_has_its_own_word"
        says "it is ready"];
    /// Something that never was a thread is shown among those that were.
    NobodySaysWhoIsCertain => ["carrick-inspect threads::tests::what_never_was_a_thread_is_shown_apart"
        says "it never was a thread"];
    /// A kernel that has only just started seems to have a damaged list.
    NoListIsABrokenOne => ["carrick-inspect threads::tests::a_kernel_without_a_list_is_not_a_broken_one"
        says "there is no list"];
    /// Each copy of a stack keeps the room of the longest one.
    ACopyKeepsItsRoom => ["carrick-inspect threads::tests::a_copy_has_no_room_to_spare"
        says "bytes for"];
    /// Any word on a stack is taken for the place that a call comes back to.
    AnybodyMayHaveCalled => ["carrick-inspect unwind::tests::a_stack_that_ends_too_early_is_cut"
        says "nobody has called it"];
    /// A stack that goes in a ring is followed for ever.
    AStackMayGoOnForEver => ["carrick-inspect unwind::tests::a_stack_that_ends_too_early_is_cut"
        says "it goes on and on"];
    /// A stack ends where nobody has read, and is called whole.
    ACutStackIsWhole => ["carrick-inspect unwind::tests::a_stack_that_ends_too_early_is_cut"
        says "nobody has read the rest"];
    /// A caller's frame may lie below that of the function that it called.
    AStackMayGoBack => ["carrick-inspect unwind::tests::a_stack_that_ends_too_early_is_cut"
        says "a stack that goes back"];
    /// A 0 where a function would return to is always the beginning of the stack. So one that was overwritten with zeros looks whole.
    AnyZeroIsTheBeginning => ["carrick-inspect unwind::tests::a_zero_is_the_beginning_only_at_the_very_end"
        says "there is more behind it"];
    /// A caller's frame may begin in the middle of a word.
    AStackMayStandAnywhere => ["carrick-inspect unwind::tests::a_stack_pointer_is_aligned" says "half a word"];
    /// A jump through a register counts as a call, or a push.
    AnyFfIsACall => ["carrick-inspect unwind::tests::only_a_call_is_a_call" says "which of them are calls"];
    /// On a Mac a CPU that has nothing to do seems to be busy in the kernel.
    NobodyIsSeenToWait => ["carrick-inspect unwind::tests::only_arm64_waits_for_an_interrupt_in_plain_sight"
        says "WFI and two NOPs"];
    /// On arm64 each register is taken for one that a function gives back. So a caller's is a number that somebody else left there.
    EveryRegisterComesBack => ["carrick-inspect unwind::tests::arm64_has_its_own_calls_and_registers"
        says "what a function gives back"];
    /// Two kernels of the same bytes are the same one, wherever a machine puts them.
    WhereItGoesDoesntMatter => ["carrick-inspect image::tests::where_a_kernel_goes_is_part_of_it"
        says "it goes elsewhere"];
    /// The machine runs other code than the file has, and nobody says so.
    OtherCodeIsOverlooked => ["carrick-inspect image::tests::a_machine_has_one_kernel"
        says "it runs other code"];
    /// A function that was put into another one twice loses its name.
    NamesTakeOneStep => ["carrick-inspect names::tests::a_name_may_be_steps_away"
        says "two steps away"];
}
