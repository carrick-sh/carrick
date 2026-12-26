//! What can go wrong in `launch.rs`, and who notices.
carrick_wire::mistakes! {
    /// A container's first program begins in the root folder, whatever folder its launch names.
    ItBeginsInTheRoot => ["carrick-guest-linux chain::tests::a_container_begins_where_it_says" says "in \"/two\" with"];
    /// A container's first program has no name, unless it gives itself one.
    TheFirstProgramHasNoName => ["carrick-guest-linux chain::tests::a_new_program_has_a_name_of_its_own" says "what /names is called"];
    /// Two folders in `PATH` have a program of this name, and the one in the last of them runs.
    PathIsSearchedBackwards => ["carrick-guest-linux chain::tests::a_container_begins_where_it_says" says "\"both\" in \"/\" with"];
}
