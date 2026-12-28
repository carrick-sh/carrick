//! What can go wrong in `usage.rs`, and who notices.
carrick_wire::mistakes! {
    /// A thread asks what it has used, and hears what its whole process has.
    AThreadHearsOfAll => ["carrick-ladder threads::a_thread_hears_what_it_has_used" says "one CPU should be at"];
    /// A bad number for whose usage is wanted, and nowhere to write it. The program hears of the place, and not of the number.
    ABadPlaceComesBeforeWhose => ["carrick-ladder threads::a_thread_hears_what_it_has_used" says "how the parent ended"];
}
