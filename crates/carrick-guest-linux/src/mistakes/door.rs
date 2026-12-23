//! What can go wrong in `door.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program makes a call that we don't have, and nobody hears of that.
    UnknownCallNotCounted => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "unknown calls were counted"];
}
