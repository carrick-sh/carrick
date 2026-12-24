//! What can go wrong in `signal.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever only asks for the mask hears that it should have said how to change it.
    HowIsAlwaysRead => [
        "carrick-ladder a_mask_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "rt_sigprocmask: not as on Linux"];
    /// A thread takes its other stack away while it's on it.
    TheStackInUseCanChange => [
        "carrick-ladder another_stack_is_remembered" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "sigaltstack: not as on Linux"];
    /// A program has a handler for the end of its children, or wants none of them to stay. Neither happens, and nobody hears of
    /// that.
    ChildrenEndUnheard => ["carrick-ladder what_a_child_would_send_is_counted"
        says "how the parent ended"];
    /// A child begins as if its parent had never said what it wants done with a signal.
    AChildForgetsTheActions => ["carrick-ladder a_child_has_a_copy_of_what_its_parent_said"
        says "how the parent ended"];
    /// A child holds back no signal and has no other stack, whatever its parent has.
    AChildHoldsNothingBack => ["carrick-ladder a_child_has_a_copy_of_what_its_parent_said"
        says "how the parent ended"];
}
