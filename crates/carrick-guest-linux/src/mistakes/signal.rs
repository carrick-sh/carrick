//! What can go wrong in `signal.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever only asks for the mask hears that it should have said how to change it.
    HowIsAlwaysRead => ["carrick-ladder a_mask_is_remembered" says "carrick's answers to"];
    /// A thread takes its other stack away while it's on it.
    TheStackInUseCanChange => ["carrick-ladder another_stack_is_remembered" says "carrick's answers to"];
}
