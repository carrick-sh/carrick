//! What can go wrong in `files.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program changes the mask for its new files, and its child has the usual one again.
    AChildHasTheUsualMask => ["carrick-ladder a_child_starts_with_what_its_parent_said"
        says "carrick's answers to"];
    /// A program without file locks still gets to them through `fcntl`.
    LocksStayReachable => ["carrick-guest-linux calls::locks_go_with_their_feature" says "without file locks"];
    /// `dup3` finds that a descriptor is bad before it looks at the flags.
    DescriptorsBeforeTheFlags => ["carrick-guest-linux calls::the_first_mistake_counts"
        says "Linux's order"];
    /// `F_DUPFD` from the limit on answers EMFILE, as if a number there might be free later.
    NoSuchNumberIsNoneFree => ["carrick-guest-linux calls::the_first_mistake_counts"
        says "Linux's order"];
    /// A `poll` that would have to wait says that nothing is ready, as if its time were up.
    PollNeverWaits => ["carrick-guest-linux calls::an_unwritten_case_is_counted"
        says "what isn't written"];
}
