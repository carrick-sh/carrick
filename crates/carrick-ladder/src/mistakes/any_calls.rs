//! What can go wrong in `any_calls`, and who notices.
carrick_wire::mistakes! {
    /// A public machine plays any list of random calls, and says which one stopped the kernel.
    AnySeedIsPlayedInPublic => ["carrick-ladder a_public_machine_plays_only_what_is_known"
        says "a public machine plays"];
    /// A list stops the kernel, and a public log says which one, with its calls.
    EverybodyReadsOfAList => ["carrick-ladder nobody_reads_which_list_stopped_the_kernel" says "a public log has"];
    /// Random calls that were never made count as calls that the kernel has stood.
    ARunThatTriesNothingIsGreen => ["carrick-ladder lists_that_try_nothing_are_red"
        says "a run without answers is green"];
}
