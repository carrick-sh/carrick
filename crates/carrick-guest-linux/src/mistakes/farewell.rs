//! What can go wrong in `farewell.rs`, and who notices.
carrick_wire::mistakes! {
    /// A process with one thread ends, and clears its word, though nobody shares its memory. Another process may have that page.
    TheLastOneClearsItsNumber => ["carrick-ladder threads::only_a_shared_memory_hears_a_farewell"
        says "whose word a farewell clears"];
    /// A thread ends, and its number stays where it was. Whoever joins it sleeps for ever.
    NobodyHearsOfAThreadsEnd => [
        "carrick-ladder threads::a_thread_has_what_its_maker_gives_it" says "how the first thread ended",
        "carrick-ladder threads::only_a_shared_memory_hears_a_farewell" says "whose word a farewell clears"];
    /// There is no memory for a thread's last word, and nobody hears of that. Whoever joins it sleeps for ever.
    AFarewellMayGoMissing => ["carrick-ladder threads::a_farewell_without_memory_ends_the_process"
        says "a child without memory is killed, and the first one hears so",
        "carrick-ladder execs::an_exec_without_memory_for_its_farewell"
        says "an execve by TheFirst finds no memory for its farewell, and the process is killed",
        "carrick-ladder execs::another_ones_exec_without_memory_for_its_farewell"
        says "an execve by Another finds no memory for its farewell, and the process is killed"];
    /// The word where a thread's number was is at a place where nothing is, and that ends the process.
    ABadPlaceEndsTheProcess => ["carrick-ladder execs::an_exec_with_a_bad_place_for_its_farewell"
        says "nothing is there, by TheFirst"];
    /// A thread's number is in shared memory that has become read-only. It stays there, and whoever sleeps there sleeps for ever.
    WhereNobodyWritesNobodyWakes => [
        "carrick-ladder threads::a_farewell_wakes_where_nobody_may_write" says "a sleeper where nobody may write",
        "carrick-ladder cases_that_run_already" says "set_tid_address-unwritable: not as on Linux"];
    /// A thread becomes another program, and whoever still has its old memory hears nothing of that.
    AnExecSaysNoFarewell => ["carrick-ladder execs::an_exec_says_farewell_to_whoever_has_the_memory"
        says "whose word it clears, by TheFirst"];
}
