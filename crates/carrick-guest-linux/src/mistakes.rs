//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A program can run its own data, although its file doesn't say so.
    EveryPartRuns => ["carrick-ladder a_stack_ends_at_a_hole" says "run?"];
    /// A part without any rights stays as it was while it was filled, so the program can read and write it.
    NoRightsIsForgotten => ["carrick-ladder a_stack_ends_at_a_hole" says "be read?"];
    /// A program can run what is on its stack, whether or not its file asks for that.
    StackAlwaysRuns => ["carrick-ladder a_stack_ends_at_a_hole" says "run?"];
    /// A program can't run what is on its stack, although its file asks for that.
    StackNeverRuns => ["carrick-ladder a_stack_ends_at_a_hole" says "run?"];
    /// A stack that grows too long goes on in one of the program's own parts.
    NoHoleBelow => ["carrick-ladder a_stack_ends_at_a_hole" says "no hole below"];
    /// `write` looks for a buffer before it looks at the descriptor.
    AddressBeforeDescriptor => ["carrick-ladder a_call_with_two_mistakes_hears_of_the_first"
        says "carrick's answers to"];
    /// `write` hands on the bytes before a hole, and says how many there were.
    HalfAPieceGoes => ["carrick-ladder a_write_stops_at_a_hole" says "carrick's answers to"];
    /// A program makes a call that we don't have, and nobody hears of that.
    UnknownCallNotCounted => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "unknown calls were counted"];
    /// A program says that it has 2^60 records of 16 bytes, and we look for none.
    ManyRecordsWrapAround => ["carrick-guest-linux a_record_is_all_in_the_user_half"
        says "1152921504606846976 records at 0x1000"];
    /// Half of a program's 16 random bytes are always zero.
    HalfOfThemAreZero => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "in every program"];
}
