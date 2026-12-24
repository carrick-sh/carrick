//! What can go wrong in `drain.rs`, and who notices.
carrick_wire::mistakes! {
    /// The CPU has taken an answer of the host by itself, and waits for an interrupt that never comes.
    OnlyInterruptsCount => ["carrick-ladder an_answer_without_an_interrupt"
        says "its answer is here, and no interrupt comes"];
}
