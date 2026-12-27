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
        says "a child without memory is killed, and the first one hears so"];
}
