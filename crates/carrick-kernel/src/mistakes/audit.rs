//! What can go wrong in `audit.rs`, and who notices.
carrick_wire::mistakes! {
    /// The idle check takes a child for lost that its parent hasn't committed yet.
    UncommittedIsLost => ["carrick-ladder an_abandoned_child_leaves_nothing"
        says "a thread could run, and nobody has queued it"];
}
