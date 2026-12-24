//! What can go wrong in `signal.rs`, and who notices.
carrick_wire::mistakes! {
    /// A signal ends a process, and its parent hears that it was SIGKILL.
    EverySignalIsSigkill => ["carrick-ladder the_first_deadly_signal_counts" says "nobody has come to place"];
    /// Whoever only asks for the mask hears that it should have said how to change it.
    HowIsAlwaysRead => ["carrick-ladder a_mask_is_remembered" says "carrick's answers to"];
    /// A thread takes its other stack away while it's on it.
    TheStackInUseCanChange => ["carrick-ladder another_stack_is_remembered" says "carrick's answers to"];
}
