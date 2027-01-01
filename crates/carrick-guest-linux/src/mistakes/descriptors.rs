//! What can go wrong in `descriptors.rs`, and who notices.
carrick_wire::mistakes! {
    /// `cp /dev/null x` stops, because the device that it has opened isn't the file that it has found.
    AnOpenNullIsAnotherFile => ["carrick-guest-linux attributes::tests::an_open_device_is_the_file_that_was_there"
        says "stat(/null), and fstat of the open one"];
    /// Whoever sleeps at a pipe hears that it has been killed, and nothing else. So SIGTERM ends it, and SIGQUIT never does.
    ASleeperIsDeaf => ["carrick-ladder a_signal_ends_a_pipes_wait" says "in a read, signal 3",
        "carrick-ladder a_signal_ends_a_read_of_the_input" says "one CPU should be at"];
    /// `fstat` says that a program's output and its errors are the same file.
    EveryOutputIsOneFile => ["carrick-guest-linux descriptors::tests::what_a_file_is"
        says "two outputs"];
    /// A new descriptor gets a number above all others, and not the lowest free one.
    NumberFromTheTop => [
        "carrick-guest-linux descriptors::tests::the_lowest_free_number" says "from 2 on",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// A new descriptor's number is looked up before its memory is there, so another CPU can take it meanwhile.
    NumberBeforeItsRoom => ["carrick-guest-linux descriptors::tests::two_never_get_one_number"
        says "a free number has no file"];
    /// `close` takes the number away, but the file stays for ever.
    CloseLeavesTheFile => [
        "carrick-guest-linux descriptors::tests::a_descriptor_outlives_its_number"
            says "files that nobody has",
        "carrick-guest-linux read::tests::a_close_beside_a_read"
            says "frames, pieces of the heap and kernel stacks never came back",
        "carrick-guest-linux open_files::ships::a_close_beside_a_read_and_a_fork"
            says "a file that nobody has is open"];
    /// `dup2` looks up the old number, and puts it over the new one some time later.
    DupOverInTwoSteps => ["carrick-guest-linux descriptors::tests::two_that_dup_crosswise"
        says "one file twice"];
    /// `dup2` without memory says so, but has closed what had the number.
    NoRoomClosesTheOld => ["carrick-guest-linux descriptors::tests::no_memory_for_a_descriptor"
        says "after ENOMEM"];
    /// `dup2` or `dup3` over a descriptor that is already open asks for memory as if the number were free.
    DupOverNeedsMemory => [
        "carrick-guest-linux descriptors::tests::dup_over_an_open_number_needs_no_memory"
            says "dup3 over an open number needs no memory",
        "carrick-guest-linux calls::dup2_and_dup3_over_an_open_descriptor_need_no_memory"
            says "dup2/dup3 over an open descriptor must take no heap pieces"];
    /// Closing a low descriptor gives up its place in the table, so putting another file there asks for memory.
    AClosedLowNumberLosesItsPlace => [
        "carrick-guest-linux descriptors::tests::a_closed_low_number_keeps_its_place"
            says "table slot (pieces() - pool().live()) stays on close of a low number",
        "carrick-guest-linux calls::closed_low_descriptor_reuses_place_without_memory"
            says "reusing a closed low descriptor must take no heap pieces"];
    /// A fork copies closed low slots into the child too, costing memory for descriptors that are no longer open.
    AClosedLowNumberCostsAFork => [
        "carrick-guest-linux descriptors::tests::a_closed_low_number_keeps_its_place"
            says "closed low numbers cost nothing at a fork"];
    /// An exec walks over closed low slots, taking extra lock holds for descriptors that are no longer open.
    AClosedLowNumberCostsAnExec => [
        "carrick-guest-linux descriptors::tests::a_closed_low_number_keeps_its_place"
            says "closed low numbers cost no extra lock holds at exec"];
    /// Closed low slots are kept across `execve` instead of being given back when the new program starts.
    AClosedLowNumberSurvivesAnExec => [
        "carrick-guest-linux descriptors::tests::a_closed_low_number_keeps_its_place"
            says "close_for_exec gives back all closed low places"];
    /// A second number for a file is closed on exec because the first one is.
    DupKeepsCloseOnExec => [
        "carrick-guest-linux descriptors::tests::close_on_exec_belongs_to_the_number"
            says "close on exec",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// A child gets as many descriptors as there were at the last look, although more have come since.
    CopyForgetsTheNewest => ["carrick-guest-linux descriptors::tests::a_copy_is_of_one_moment"
        says "the child's"];
    /// A child's copy looks at some descriptors after the others, and hears nothing of what has changed in between.
    CopyInSteps => [
        "carrick-guest-linux descriptors::tests::a_file_on_the_move_is_in_every_copy" says "a child has lost a file",
        "carrick-guest-linux descriptors::tests::a_copy_is_of_one_moment" says "the child's",
        "carrick-guest-linux open_files::ships::a_close_beside_a_read_and_a_fork"
            says "the child has what was closed first, and not what was closed after it"];
    /// While a fork copies the table, somebody closes a descriptor that it already has. The child has it all the same.
    ACopyKeepsWhatWasClosed => [
        "carrick-guest-linux descriptors::tests::a_copy_is_of_one_moment"
            says "the child's",
        "carrick-guest-linux open_files::ships::a_close_beside_a_read_and_a_fork"
            says "the child has what was closed first, and not what was closed after it"];
    /// The same, if somebody only changes whether it closes on exec.
    ACopyMissesTheMark => ["carrick-guest-linux descriptors::tests::a_copy_is_of_one_moment"
        says "close on exec, in the child"];
    /// The same again, if a number was only reserved then and has its file by now.
    ACopyPassesOverWhatIsReserved => ["carrick-guest-linux descriptors::tests::a_file_comes_beside_a_fork"
        says "a reserved number stays"];
    /// A fork fails in the middle, for want of memory. Its unfinished copy stays, and every change goes into it too.
    AFailedForkLeavesItsCopy => [
        "carrick-guest-linux descriptors::tests::no_memory_for_a_descriptor" says "left behind, with",
        "carrick-guest-linux descriptors::tests::each_fork_has_its_own_number" says "after one that failed"];
    /// The numbers of the forks that copy one table only go up. So they run out some day, although hardly any is taken.
    NoCopysNumberIsFreeAgain => ["carrick-guest-linux descriptors::tests::each_fork_has_its_own_number"
        says "after one that is whole"];
    /// However many there are, a fork copies all of them in one hold of the lock.
    CopyInOneHold => [
        "carrick-guest-linux descriptors::tests::a_copy_of_very_many" says "in one hold",
        "carrick-guest-linux descriptors::tests::no_hold_is_long" says "too many steps",
        "carrick-ladder a_full_table_holds_nobody_up" says "LOCK: too many steps in one hold"];
    /// A fork copies in pieces, but three times as many files at once.
    CopyInLongPieces => ["carrick-guest-linux descriptors::tests::no_hold_is_long" says "too many steps in one hold: a fork,"];
    /// A fork finds late that there is no memory, and lets go of all that it has copied while it holds the lock.
    AFailedCopyGoesUnderTheLock => ["carrick-guest-linux descriptors::tests::no_hold_is_long"
        says "too many steps in one hold: a fork without enough memory"];
    /// A fork looks for numbers that are only reserved while it holds the lock.
    ReservedNumbersGoUnderTheLock => ["carrick-guest-linux descriptors::tests::no_hold_is_long"
        says "too many steps in one hold: a fork beside a reserved number"];
    /// A new program has the old one's input and outputs, and nothing else. Nobody could give it a pipe.
    OnlyThreeSurviveAnExec => [
        "carrick-guest-linux descriptors::tests::an_exec_closes_only_what_asked" says "open after an exec",
        "carrick-ladder a_new_program_has_the_pipe_of_the_old_one" says "carrick's answers to"];
    /// Whoever closes half a million descriptors keeps the CPU until all are closed, and doesn't hear a kill.
    ClosingIsOneStretch => [
        "carrick-ladder whoever_closes_many_gives_way" says "one CPU should be at",
        "carrick-ladder a_kill_comes_in_the_middle_of_a_long_close" says "a long close on one CPU"];
    /// It gives way after each stretch, but goes on when it has been killed.
    ClosingIsDeaf => [
        "carrick-ladder whoever_closes_many_gives_way" says "the order in which files close after a kill",
        "carrick-ladder a_kill_comes_in_the_middle_of_a_long_close" says "a long close on one CPU: not \"the last one closed before"];
    /// After its first stretch it has given way, and forgets the rest.
    ClosingStopsAtABreath => ["carrick-ladder whoever_closes_many_gives_way" says "how the parent ended"];
    /// Each stretch but the first begins one number too late, and that one stays open.
    ALaterStretchSkipsOne => ["carrick-guest-linux descriptors::tests::no_hold_is_long" says "still open"];
    /// Only the first stretch knows where the range ends. The others close whatever comes behind it.
    ALaterStretchHasNoEnd => ["carrick-guest-linux descriptors::tests::no_hold_is_long" says "closed too much"];
    /// What has close-on-exec stays open.
    ExecClosesNothing => [
        "carrick-guest-linux descriptors::tests::an_exec_closes_only_what_asked" says "open after an exec",
        "carrick-ladder a_child_becomes_another_beside_its_parent" says "the new program can't have the output",
        "carrick-ladder a_pipe_says_that_a_child_is_another_program" says "the new program and its parent"];
    /// An `execve` closes a descriptor that a fork has already copied. The child has it all the same.
    NoCopyHearsOfAnExec => ["carrick-guest-linux descriptors::tests::two_copies_beside_any_change"
        says "the child's, step"];
    /// `close_range` goes on behind its last number.
    RangeHasNoEnd => [
        "carrick-guest-linux descriptors::tests::a_range_is_closed_or_marked" says "on exec",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// `close_range` closes at once what should only close on exec.
    CloseRangeAlwaysCloses => [
        "carrick-guest-linux descriptors::tests::a_range_is_closed_or_marked" says "on exec",
        "carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"];
    /// Nobody asks whether a write may wait.
    NonblockingWaits => ["carrick-guest-linux calls::a_nonblocking_write_doesnt_wait"
        says "with a full stream"];
    /// A number is only looked up, and not reserved. So the next one to ask gets the same.
    AReservationIsALook => ["carrick-guest-linux descriptors::tests::a_reserved_number_is_nobodys"
        says "past a reserved number"];
    /// `close` takes a number away from a call that is still making its file.
    CloseTakesAReservedNumber => [
        "carrick-guest-linux descriptors::tests::a_reserved_number_is_nobodys"
            says "close of a reserved one",
        "carrick-guest-linux descriptors::tests::an_undone_call_closes_no_strangers_file"
            says "a stranger closes it"];
    /// `dup2` does the same.
    DupCoversAReservedNumber => ["carrick-guest-linux descriptors::tests::a_reserved_number_is_nobodys"
        says "dup2 onto a reserved one"];
    /// A child doesn't have a number that was only reserved, but passes over it.
    ACopyHidesWhatWasReserved => ["carrick-guest-linux descriptors::tests::a_reserved_number_is_nobodys"
        says "it's free in a child"];
    /// A call fails, and keeps the numbers that it had reserved.
    AReservedNumberIsLost => ["carrick-guest-linux descriptors::tests::two_numbers_or_none"
            says "both are free again",
        "carrick-ladder a_pipe_that_fails_leaves_no_number" says "nobody has a number"];
    /// `close_range` leaves out a number whose file isn't there yet, also if it only marks. So the file stays open over an
    /// `execve`.
    NobodyMarksAReservedNumber => ["carrick-guest-linux descriptors::tests::a_reserved_number_is_nobodys"
        says "marked before its file was there"];
    /// A call makes its files although there are too few numbers for them, and says EMFILE only then.
    NoNumberIsHeardOfLate => ["carrick-guest-linux descriptors::tests::two_numbers_or_none"
        says "a file without a number"];
    /// The files are made, and only then is there memory for their numbers, or not.
    FillNeedsMemory => ["carrick-guest-linux descriptors::tests::a_reserved_number_needs_no_more_memory"
        says "there is memory for a file"];
    /// A new file is there before it is marked as close-on-exec, and a fork comes in between. The child hands it on to the
    /// program that it starts.
    AMarkComesAfterItsFile => ["carrick-guest-linux descriptors::tests::a_child_gets_both_files_or_none"
        says "a file without its mark"];
    /// One end of a pipe is there before the other, and a fork comes in between.
    FillsOneByOne => ["carrick-guest-linux descriptors::tests::a_child_gets_both_files_or_none"
        says "a child has one of two files"];
    /// Concurrent sibling forks are not bounded by `MOST_COPIES`, letting `Table::each_copy` grow unboundedly.
    UnlimitedCopies => ["carrick-guest-linux descriptors::tests::concurrent_copies_are_bounded"
        says "extra fork did not wait for a copy slot"];
    /// A fork that runs out of memory before registering its copy forgets to release its copy slot.
    NoMemoryKeepsCopySlot => ["carrick-guest-linux descriptors::tests::failed_copy_releases_its_slot"
        says "slot leaked after NoMemory"];
    /// A fork that breaks off in the middle forgets to release its copy slot.
    BrokenCopyKeepsCopySlot => ["carrick-guest-linux descriptors::tests::failed_copy_releases_its_slot"
        says "slot leaked after breaks_off"];
    /// Nobody writes down what an open file has locked. So its lock goes with the call.
    ALockGoesWithItsCall => ["carrick-ladder cases_that_run_already_a_m" says "file_locks"];
}
