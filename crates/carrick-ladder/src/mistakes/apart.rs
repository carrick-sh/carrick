//! What can go wrong in `apart`, and who notices.
carrick_wire::mistakes! {
    /// A file of the core names a crate of Linux's as Rust writes it, and only cargo's way is looked for.
    OneSpellingIsEnough => [
        "carrick-ladder apart::tests::each_way_to_name_linux_is_seen" says "whom this names: use carrick_linux_abi::Pid;",
        "carrick-ladder the_core_names_no_linux" says "names no crate of Linux's any more"];
    /// The runner and the image store stand on Linux, and the core gets their files too.
    WhateverIsntLinuxsIsTheCores => ["carrick-ladder apart::tests::a_new_crate_is_the_cores" says "whose is what"];
    /// A file of the core names Linux no more, and its line stays. Then it may do so again, and nobody hears of it.
    AStaleLineStays => ["carrick-ladder apart::tests::the_list_only_shrinks" says "take it off the list"];
    /// A line of the core asks for that feature with `cfg!`, and only attributes are looked at.
    OnlyAnAttributeAsks => ["carrick-ladder apart::tests::only_the_models_ask_for_their_feature" says "who asks here"];
    /// A crate of the core uses the runner in its tests, and Linux with it.
    TheCoreMayUseTheRunner => ["carrick-ladder apart::tests::only_a_list_of_mistakes_names_the_runner"
        says "whom crates/carrick-new/src/lib.rs names: use carrick_ladder::run;"];
}
