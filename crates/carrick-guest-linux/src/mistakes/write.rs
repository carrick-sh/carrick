//! What can go wrong in `write.rs`, and who notices.
carrick_wire::mistakes! {
    /// `write` looks for a buffer before it looks at the descriptor.
    AddressBeforeDescriptor => [
        "carrick-ladder a_call_with_two_mistakes_hears_of_the_first" says "carrick's answers to",
        "carrick-ladder every_listed_program_ran" says "not as on Linux"];
    /// The bytes of a `write` are fetched from the program twice.
    APieceIsFetchedTwice => ["carrick-ladder on_carrick::a_write_copies_each_piece_once"
        says "copies for a write"];
}
