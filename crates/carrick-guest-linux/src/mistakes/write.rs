//! What can go wrong in `write.rs`, and who notices.
carrick_wire::mistakes! {
    /// `write` looks for a buffer before it looks at the descriptor.
    AddressBeforeDescriptor => [
        "carrick-ladder a_call_with_two_mistakes_hears_of_the_first" says "carrick's answers to",
        "carrick-ladder every_listed_program_ran" says "not as on Linux"];
    /// `write` hands on the bytes before a hole, and says how many there were.
    HalfAPieceGoes => ["carrick-ladder a_write_stops_at_a_hole" says "carrick's answers to"];
}
