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
    /// `write` hands on the bytes before a hole, and says how many there were.
    HalfAPieceGoes => ["carrick-ladder a_write_stops_at_a_hole" says "carrick's answers to"];
    /// A program makes a call that we don't have, and nobody hears of that.
    UnknownCallNotCounted => ["carrick-ladder on_carrick::an_unknown_call_is_counted"
        says "unknown calls were counted"];
    /// `writev` looks where its pieces are, although there are none.
    NoPiecesNeedAPlace => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says ": 0 pieces at 0x1000"];
    /// `poll` takes as many descriptors as the process could allow itself, and not as many as it may have open.
    PollGoesByTheHardLimit => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says "1001 descriptors at 0x1000"];
    /// An address keeps only its low half. Every test program that is small enough goes on working.
    HalfOfAnAddress => ["carrick-guest-linux an_address_is_in_the_user_half" says "0x7fff00001000"];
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
    /// `fstat` says that a program's output and its errors are the same file.
    EveryOutputIsOneFile => ["carrick-guest-linux descriptors::tests::what_a_file_is"
        says "two outputs"];
    /// A new descriptor gets a number above all others, and not the lowest free one.
    NumberFromTheTop => ["carrick-guest-linux descriptors::tests::the_lowest_free_number"
        says "from 2 on"];
    /// A closed number isn't found again, because the search begins above it.
    CloseHidesTheNumber => ["carrick-guest-linux descriptors::tests::each_number_is_the_lowest"
        says "the lowest from"];
    /// After a search from a higher number, the free ones below it count as taken.
    GapIsForgotten => ["carrick-guest-linux descriptors::tests::each_number_is_the_lowest"
        says "the lowest from"];
    /// A new descriptor's number is looked up before its memory is there, so another CPU can take it meanwhile.
    NumberBeforeItsRoom => ["carrick-guest-linux descriptors::tests::two_never_get_one_number"
        says "a free number has no file"];
    /// `close` takes the number away, but the file stays for ever.
    CloseLeavesTheFile => ["carrick-guest-linux descriptors::tests::a_descriptor_outlives_its_number"
        says "files that nobody has"];
    /// `dup2` looks up the old number, and puts it over the new one some time later.
    DupOverInTwoSteps => ["carrick-guest-linux descriptors::tests::two_that_dup_crosswise"
        says "one file twice"];
    /// `dup2` without memory says so, but has closed what had the number.
    NoRoomClosesTheOld => ["carrick-guest-linux descriptors::tests::no_memory_for_a_descriptor"
        says "after ENOMEM"];
    /// A second number for a file is closed on exec because the first one is.
    DupKeepsCloseOnExec => ["carrick-guest-linux descriptors::tests::close_on_exec_belongs_to_the_number"
        says "close on exec"];
    /// A child gets as many descriptors as there were when the fork began, although more have come since.
    CopyForgetsTheNewest => ["carrick-guest-linux descriptors::tests::a_copy_is_of_one_moment"
        says "the child's"];
    /// A child's copy looks at one descriptor after the other, and others change the table in between.
    CopyInSteps => ["carrick-guest-linux descriptors::tests::a_copy_is_of_one_moment"
        says "the child's"];
    /// What has close-on-exec stays open.
    ExecClosesNothing => ["carrick-guest-linux descriptors::tests::an_exec_closes_only_what_asked"
        says "open after an exec"];
}
