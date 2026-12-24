//! What can go wrong in `about.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program sets a limit, nobody holds it, and nobody hears of that.
    ALimitThatNobodyHolds => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "carrick's answers to"];
    /// A program allows itself five seconds of CPU time. It may go on for ever, and nobody hears of that.
    ALimitOnTimeIsForgotten => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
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
}
