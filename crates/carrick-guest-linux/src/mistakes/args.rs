//! What can go wrong in `args.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program has room for half of an address, and hears that the whole one is no longer than that.
    AnAddressSaysOnlyWhatCame => ["carrick-ladder cases_that_run_already_t_z" says "tcp_arguments: not as on Linux"];
    /// A futex can be at any address, also at one that no CPU changes in one step.
    AFutexIsAnywhere => ["carrick-ladder programs_from_the_manuals" says "futex_wake: not as on Linux"];
    /// A record is copied out of a program's memory a second time, and what was checked isn't what is used.
    ARecordIsFetchedTwice => ["carrick-ladder a_record_is_copied_once" says "copies for a record, twice"];
    /// A page of a record has no memory, and the program goes on without it.
    NobodyHearsOfNoMemory => [
        "carrick-ladder a_clone_may_end_its_caller" says "1 pages missing, 0 processes ended"];
    /// `writev` looks where its pieces are, although there are none.
    NoPiecesNeedAPlace => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says ": 0 pieces at 0x1000"];
    /// `dup3` finds that a descriptor is bad before it sees that both are the same.
    TheSameTwiceIsABadDescriptor => ["carrick-guest-linux dup3_wants_two_descriptors" says "dup3's two"];
    /// `poll` takes as many descriptors as the process could allow itself, and not as many as it may have open.
    PollGoesByTheHardLimit => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says "1001 descriptors at 0x1000"];
    /// A program says that a record is at an address outside the user half. That stops the kernel, and not only the program's call.
    ABadAddressStopsTheKernel => ["carrick-ladder machine::the_known_lists_stop_nobody" says "the kernel stopped"];
    /// `poll` with a list of nothing takes any address for it, as `writev` does.
    NoListIsAnywhere => ["carrick-guest-linux each_call_counts_its_records_in_its_own_way"
        says "0 descriptors at 0x1000"];
    /// `getrandom` with a very long length is a bad address, and not as many bytes as there is room for.
    GetrandomTakesAllOfItsLength => ["carrick-guest-linux a_length_is_read_as_its_call_does"
        says "getrandom, 0x7ffff001 bytes"];
    /// `getdents64` takes a length of 2^31 or more for that much room. `linux_reads_the_room_for_names_as_we_do` notices it too, but only
    /// Linux has that test.
    RoomForLessThanNothing => ["carrick-guest-linux folders::tests::linux_said_it_of_each_mistake" says "room for 2^31"];
    /// `writev` answers EFAULT to a negative length.
    ANegativePieceIsAFault => ["carrick-guest-linux writev_looks_at_all_its_pieces_first"
        says "a negative length"];
    /// Each piece of `writev`'s stays within the limit, and together they don't. So its answer isn't what it wrote.
    PiecesHaveNoLimitTogether => ["carrick-guest-linux writev_looks_at_all_its_pieces_first"
        says "together"];
    /// `writev`'s list runs into a hole, and a wrong length before that goes unnoticed.
    AHoleHidesALength => ["carrick-guest-linux calls::a_list_that_runs_into_a_hole" says "of a list with a hole"];
    /// A `Place` refuses a record as a whole if its end goes past the user half, even when Linux writes it number by number (#5040).
    ARecordAtTheEndWantsAllItsRoom => ["carrick-ladder records_at_the_end_write_what_fits"
        says "records at the end of the user half didn't match x86-64 Linux"];
    /// Even a short `writev` or `readv` list asks the heap for memory instead of staying on the stack.
    SmallPiecesNeedMemory => ["carrick-guest-linux calls::small_writev_and_readv_need_no_memory"
        says "small writev and readv must take no heap pieces"];
    /// A bad length of `clone3`'s record is EFAULT if the place is bad too.
    TheSizeComesAfterThePlace => ["carrick-ladder cases_that_run_already_a_e" says "clone3: not as on Linux"];
    /// Whoever has a longer record than this kernel knows can't ask for anything, though the rest of it is 0.
    ALongerRecordIsRefused => ["carrick-ladder cases_that_run_already_a_e" says "clone3: not as on Linux"];
    /// A program asks `clone3` for something that this kernel hasn't heard of, and never learns that it hasn't got it.
    NonsenseBehindTheEndIsFine => ["carrick-ladder cases_that_run_already_a_e" says "clone3: not as on Linux"];
    /// Nobody can read the first bytes of a record, and the program doesn't hear that it asks for something that this kernel hasn't heard of.
    TheRecordComesFirst => ["carrick-ladder cases_that_run_already_a_e" says "clone3-order: not as on Linux"];
    /// The same if nobody can read the page after the one where that is.
    APieceLiesInTwoPages => ["carrick-ladder cases_that_run_already_a_e" says "clone3-order: not as on Linux"];
    /// A bad second number in `clone3`'s `set_tid` is EINVAL, though Linux doesn't get as far as that number.
    EachChosenNumberCounts => ["carrick-ladder clone3::only_the_first_number_is_a_mistake" says "which numbers are a mistake"];
    /// There is room for more events than an `int` can count the bytes of, and the call takes that.
    RoomForAnyCountOfEvents => ["carrick-ladder epolls::a_set_refuses_what_linux_refuses" says "what a set refuses"];
    /// The names are longer than any list may be, and the program hears that it has to bring more room.
    AListThatIsTooLongNeedsRoom => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// A value is longer than the room for it, and the kernel writes over what comes behind.
    AnAttributeGoesPastItsRoom => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// A value is longer than any may be, and the file gets it.
    AnAttributeMayBeLonger => ["carrick-ladder cases_that_run_already_f_m" says "file_attributes: not as on Linux"];
    /// `sendto` with an address that isn't there sends all the same.
    NobodyLooksWhetherAnAddressIsThere => ["carrick-ladder cases_that_run_already_t_z" says "tcp_messages: not as on Linux"];
}
