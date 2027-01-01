//! What can go wrong in `refused`, and who notices.
carrick_wire::mistakes! {
    /// A program prints its record although Linux refused it a call, and nobody asks why.
    NobodyNeedsItsCalls => ["carrick-ladder early::a_program_without_its_calls_says_so"
        says "recursionguard didn't notice"];
    /// A case that has to pass goes without a list of its calls, and nobody objects.
    AnybodyMayGoUnheard => ["carrick-ladder refused::tests::only_a_later_slice_has_cases_that_nobody_hears"
        says "`wait4` can go unheard"];
    /// Nobody heard the last call that a program made, and its record looks like any other.
    ALostCallIsFine => ["carrick-ladder early::a_lost_call_is_seen" says "nobody misses `write`"];
}
