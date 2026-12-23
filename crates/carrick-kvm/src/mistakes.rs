//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The embedder has a handler for the signal that kicks a CPU, and hears nothing of it. Then a CPU's thread takes
    /// what was sent to the embedder.
    HandlerNotSeen => ["carrick-kvm a_kick_signal_that_is_in_use_is_refused"
        says "somebody handles it"] only_on "x86_64";
    /// Somebody ignores the signal, so it is free. We refuse it all the same.
    IgnoredIsInUse => ["carrick-kvm a_kick_signal_that_is_in_use_is_refused"
        says "nobody handles it"] only_on "x86_64";
}
