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
    AFunctionIsWhereItsLineIs => ["carrick-ladder each_function_has_one_file" says "in which files one function is"];
    /// A thread got a CPU while somebody read its stack. What he has is of two moments, and he shows it all the same.
    AThreadThatRanCounts => ["carrick-inspect threads::tests::a_stack_counts_only_if_nobody_was_on_it"
        says "a stack that somebody was on"];
}
