//! What can go wrong in `signal.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever only asks for the mask hears that it should have said how to change it.
    HowIsAlwaysRead => ["carrick-ladder a_mask_is_remembered" says "carrick's answers to"];
    /// A thread takes its other stack away while it's on it.
    TheStackInUseCanChange => ["carrick-ladder another_stack_is_remembered" says "carrick's answers to"];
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
    /// A new program has a handler that was in the memory of the old one.
    HandlersSurviveAnExec => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A shell starts a program that is to ignore a signal, and that ends it.
    NobodyIgnoresAnyMore => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A signal is ignored, and its action still has the old program's flags, restorer and mask.
    FlagsSurviveAnExec => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A new program has another stack for its handlers, somewhere in the memory of the old one.
    TheOtherStackStays => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
    /// A new program can't see that the old one's other stack had `SS_AUTODISARM`.
    AnExecForgetsAFlag => ["carrick-ladder a_new_program_has_one_flag_of_the_old_stack" says "carrick's answers to"];
    /// A new program holds back no signal, whatever the old one held back.
    AnExecHoldsNothingBack => ["carrick-ladder a_new_program_keeps_what_linux_lets_it_keep" says "carrick's answers to"];
}
