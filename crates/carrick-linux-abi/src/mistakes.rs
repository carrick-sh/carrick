//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A payload may have more in it than it says.
    LeftOverPasses => ["carrick-linux-abi a_payload_with_something_left_over_is_refused"
        says "read takes what write never makes"];
    /// A part of a program is compared only with the one before it. That will do as long as the file has
    /// them in order.
    OnlyNeighboursMeet => ["carrick-linux-abi a_damaged_program_is_refused_and_never_panics"
        says "the rules say Err(Overlaps"];
}
