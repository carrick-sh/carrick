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
    AddressBeforeDescriptor => [
        "carrick-ladder a_call_with_two_mistakes_hears_of_the_first" says "carrick's answers to",
        "carrick-ladder every_listed_program_ran" says "not as on Linux"];
    /// A record is copied out of a program's memory a second time, and what was checked isn't what is used.
    ARecordIsFetchedTwice => ["carrick-ladder a_record_is_copied_once" says "copies for a record, twice"];
    /// The bytes of a `write` are fetched from the program twice.
    APieceIsFetchedTwice => ["carrick-ladder on_carrick::a_write_copies_each_piece_once"
        says "copies for a write"];
    /// A program makes a call that we don't have, and nobody hears of that.
    UnknownCallNotCounted => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "unknown calls were counted"];
    /// A program without `rseq` still gets to that call, and it alone. Every other call of a feature that is off is
    /// refused.
    RseqStaysReachable => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
    /// The kernel hears which features are off, and gives the program all of them.
    TheSetGetsLost => [
        "carrick-ladder a_call_that_is_off_is_no_gap" says "all of them off",
        "carrick-ladder on_carrick::a_program_without_a_feature" says "gaps without everything"];
    /// `writev` looks where its pieces are, although there are none.
    NoPiecesNeedAPlace => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says ": 0 pieces at 0x1000"];
    /// `dup3` finds that a descriptor is bad before it sees that both are the same.
    TheSameTwiceIsABadDescriptor => ["carrick-guest-linux dup3_wants_two_descriptors" says "dup3's two"];
    /// `poll` takes as many descriptors as the process could allow itself, and not as many as it may have open.
    PollGoesByTheHardLimit => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says "1001 descriptors at 0x1000"];
    /// `getrandom` with a very long length is a bad address, and not as many bytes as there is room for.
    GetrandomTakesAllOfItsLength => ["carrick-guest-linux a_length_is_read_as_its_call_does"
        says "getrandom, 0x7ffff001 bytes"];
    /// `writev` answers EFAULT to a negative length.
    ANegativePieceIsAFault => ["carrick-guest-linux writev_looks_at_all_its_pieces_first"
        says "a negative length"];
    /// Each piece of `writev`'s stays within the limit, and together they don't. So its answer isn't what it wrote.
    PiecesHaveNoLimitTogether => ["carrick-guest-linux writev_looks_at_all_its_pieces_first"
        says "together"];
    /// Half of a program's 16 random bytes are always zero.
    HalfOfThemAreZero => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "in every program"];
}
