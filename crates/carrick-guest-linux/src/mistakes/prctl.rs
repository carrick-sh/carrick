//! What can go wrong in `prctl.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks `prctl` for something that nobody has written, and nobody hears of that.
    AnotherOperationIsNoGap => ["carrick-guest-linux calls::another_operation_of_prctl_is_counted" says "gaps in carrick"];
    /// A capability becomes ambient that the process can't pass on.
    ARightThatNobodyHas => [
        "carrick-ladder programs_from_the_manuals" says "itself: not as on Linux"];
}
