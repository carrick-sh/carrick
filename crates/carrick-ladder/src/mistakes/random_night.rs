//! What can go wrong in `random_night`, and who notices.
carrick_wire::mistakes! {
    /// A night's first number stands in the public log as it is.
    EverybodyReadsTheFirstNumber => ["carrick-ladder night::the_first_number_is_for_whoever_has_the_key"
        says "the log has the number"] only_on "x86_64";
    /// The first number can't be encrypted, and the night goes on without the line.
    NobodyMissesTheLine => ["carrick-ladder night::no_number_without_its_line" says "it goes on without the line"] only_on "x86_64";
    /// The first number is random, and the log names a seed.
    TheLogNamesASeed => ["carrick-ladder night::with_a_random_first_number_the_log_names_no_seed" says "the log names a seed"] only_on "x86_64";
    /// A public log has a difference with its number, and later the kernel stops at one that follows.
    ADifferenceIsSaidBeforeAStop => ["carrick-ladder night::a_stop_leaves_no_number_behind" says "the log has the number"] only_on "x86_64";
}
