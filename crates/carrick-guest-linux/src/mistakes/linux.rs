//! What can go wrong in `linux.rs`, and who notices.
carrick_wire::mistakes! {
    /// The kernel hears which features are off, and gives the program all of them.
    TheSetGetsLost => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
    /// A fork gives its child every feature, also those that the parent hasn't got.
    AChildGetsEverything => ["carrick-ladder a_child_has_its_parents_features"
        says "a child's gaps"];
    /// A child runs beside its parent in one memory, and both have the same other stack for their handlers.
    AStackWithTwoOwners => ["carrick-ladder cases_that_run_already_a_m" says "clone-stack: not as on Linux"];
    /// A process has ended, and its parent hears of that while the outputs are still open.
    AnEndLeavesFilesOpen => ["carrick-guest-linux calls::an_output_closes_with_its_last_descriptor"
        says "what the host hears"];
    /// A child gets the three descriptors of a new program, and not those of its parent.
    AChildStartsWithThree => ["carrick-ladder a_child_has_its_own_descriptors"
        says "how the parent ended"];
    /// A child has its parent's descriptors, but what is open is its own. So its parent never sees a flag that the child sets.
    AChildOpensItsOwn => ["carrick-ladder a_child_has_its_own_descriptors"
        says "how the parent ended"];
    /// A process has ended, and its parent hears of that before its files are closed.
    StatusBeforeTheFiles => ["carrick-ladder a_childs_output_closes_beside_its_parent"
        says "is still open for the host"];
    /// Its files are closed, but what that leaves behind waits until its parent has heard.
    ClosesAfterTheStatus => ["carrick-ladder a_childs_output_closes_beside_its_parent"
        says "is still open for the host"];
    /// A process ends with very many open files, and its CPU hears nothing until all are closed.
    AnEndNeverPauses => ["carrick-ladder an_end_with_many_files_looks_at_the_clock"
        says "the parent goes on before the sleeper"];
    /// The same for one that has very many children, until all of them have another parent.
    AParentsEndNeverPauses => ["carrick-ladder an_end_with_many_children_looks_at_the_clock"
        says "the parent goes on before the sleeper"];
    /// It closes some of them, and its parent hears of the end while the others are still open.
    AnEndStopsAtItsFirstPause => ["carrick-ladder the_last_of_many_closes_beside_the_parent"
        says "is still open for the host"];
    /// The embedder asks a program to end. All seems well, and the program hears nothing.
    NobodyHearsWhoAsks => ["carrick-ladder a_program_is_asked" says "what the program says next"];
    /// A thread gives its number back, and only then clears the word where that is. Somebody else may have the number by then.
    TheNumberGoesFirst => ["carrick-ladder threads::a_threads_number_goes_last"
        says "who has the thread's number"];
    /// The kernel looks if anybody waits who could go on, and nobody tells it which entries are in the sets.
    NobodyShowsASetsEntries => ["carrick-ladder epolls::a_wait_for_a_set_ends_with_its_time" says "objects wait that nobody shows"];
    /// A process has ended, and its parent hears of that while some of its files' entries are in sets still.
    TheStatusBeforeTheRest => ["carrick-ladder epolls::whoever_hears_of_an_end_finds_no_entry_of_its_files"
        says "an end has left no entry behind"];
}
