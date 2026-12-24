//! What can go wrong in `files.rs`, and who notices.
carrick_wire::mistakes! {
    /// `readv` stops once it has read a page.
    AReadEndsWithAPage => ["carrick-ladder one_read_fills_many_buffers" says "how one process with both ends of a pipe ended"];
    /// A program without file locks still gets to them through `fcntl`.
    LocksStayReachable => ["carrick-guest-linux calls::locks_go_with_their_feature" says "without file locks"];
    /// `dup3` finds that a descriptor is bad before it looks at the flags.
    DescriptorsBeforeTheFlags => ["carrick-guest-linux calls::the_first_mistake_counts"
        says "Linux's order"];
    /// `F_DUPFD` from the limit on answers EMFILE, as if a number there might be free later.
    NoSuchNumberIsNoneFree => ["carrick-guest-linux calls::the_first_mistake_counts"
        says "Linux's order"];
    /// A child gets the umask of a new program, and not that of its parent.
    AChildHasTheUsualMask => ["carrick-ladder a_child_has_a_copy_of_what_its_parent_said"
        says "how the parent ended"];
    /// A fork copies a long table of descriptors without a break, and nobody else gets its CPU meanwhile.
    ALongForkNeverBreathes => ["carrick-ladder a_fork_with_many_files_gives_way"
        says "a wait takes them in the order"];
    /// `close_range` does the same.
    ALongCloseNeverBreathes => ["carrick-ladder a_long_close_range_gives_way"
        says "a wait takes them in the order"];
    /// A `poll` that would have to wait says that nothing is ready, as if its time were up.
    PollNeverWaits => ["carrick-guest-linux calls::an_unwritten_case_is_counted"
        says "what isn't written"];
}
