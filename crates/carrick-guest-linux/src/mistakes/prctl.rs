//! What can go wrong in `prctl.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks `prctl` for something that nobody has written, and nobody hears of that.
    AnotherOperationIsNoGap => ["carrick-guest-linux calls::another_operation_of_prctl_is_counted" says "gaps in carrick"];
    /// A thread gives itself a short name, and what is behind that has to be there too. If it's a hole, that is EFAULT.
    ANameGoesOnBehindItsZero => ["carrick-guest-linux calls::a_name_ends_at_its_zero" says "left"];
    /// A capability becomes ambient that the process can't pass on.
    ARightThatNobodyHas => [
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
    /// `prctl(PR_SET_MDWE)` updates `OfTheMemory` without taking `Space::change`, letting a concurrent fork copy old memory with the new rule.
    SetNewCodeOutsideChange => ["carrick-ladder shared::fork_copies_mdwe_with_memory"
        says "fork copied PR_SET_MDWE without word"];
    /// `prctl(PR_SET_DUMPABLE)` or `prctl(PR_SET_THP_DISABLE)` updates `OfTheMemory` without taking `Space::change`, letting a concurrent fork copy old memory with the new value.
    SetMemoryFlagOutsideChange => [
        "carrick-ladder shared::fork_copies_dumpable_with_memory"
            says "the child has the old word with the new value",
        "carrick-ladder shared::fork_copies_thp_with_memory"
            says "the child has the old word with the new value",
    ];
}
