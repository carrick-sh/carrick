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
    /// A page of a record has no memory, and the program goes on without it.
    NobodyHearsOfNoMemory => ["carrick-ladder a_place_without_memory_ends_the_program"
        says "a page without memory"];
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
    /// A fork gives its child every feature, also those that the parent hasn't got.
    AChildGetsEverything => ["carrick-ladder a_child_has_its_parents_features"
        says "a child's gaps"];
    /// A parent ends before its child, and nobody ever waits for that one. Process 1 should.
    OrphansAreNobodys => ["carrick-ladder programs_that_only_need_children"
        says "subshell: not as on Linux"];
    /// A fork has got its child's number, and then there is no memory. Nobody else gets that number again.
    NoMemoryKeepsTheNumber => ["carrick-guest-linux family::tests::no_memory_for_a_child"
        says "a child that never was has a number"];
    /// The same, but the child had all that its family needs, and the kernel's half of the fork has failed.
    FailedForkKeepsTheNumber => ["carrick-ladder a_fork_without_memory_is_refused"
        says "are out after a fork has failed"];
    /// After the highest number they begin again, and nobody looks whether a number is still taken.
    TwoHaveOneNumber => ["carrick-guest-linux family::tests::after_the_highest_number"
        says "the next ones that are free"];
    /// A child asks for its parent's number, and hears that this is outside its container.
    NobodyHasAParent => ["carrick-ladder a_process_knows_who_it_is"
        says "what two processes hear"];
    /// There is no memory for a page that a program writes from, and it hears that its address is bad.
    NoMemoryIsABadPlace => ["carrick-ladder no_memory_for_a_childs_write"
        says "a child without memory is killed"];
    /// A process without children waits for one, for ever.
    NobodyIsForgotten => ["carrick-ladder a_wait_without_children" says "it is still waiting for the kernel"];
    /// A parent waits for a child that still runs, and hears that it has none.
    LivingIsNobody => ["carrick-ladder a_wait_that_comes_first" says "carrick's answers to"];
    /// A parent waits for one child, and gets the end of another one that ended first.
    AnyChildWillDo => ["carrick-ladder a_child_that_ends_first" says "carrick's answers to"];
    /// Several children have ended, and a wait for any of them takes the one that ended first. Linux takes the one that came
    /// to this parent first.
    WhoeverEndsFirstIsFirst => [
        "carrick-guest-linux family::tests::a_row_keeps_its_order" says "whom a wait takes",
        "carrick-ladder a_wait_takes_whoever_came_first" says "in the order in which they came"];
    /// Several children have ended, and a wait for any of them takes the one with the lowest number. An orphan with a low
    /// number may have come last.
    ARowGoesByTheNumbers => [
        "carrick-guest-linux family::tests::a_row_keeps_its_order" says "whom a wait takes",
        "carrick-ladder orphans_come_after_the_others" says "in the order in which they came"];
    /// A process ends while the first one sleeps in a wait. Its children move to that one, one of them is over, and that ends the
    /// wait, although their parent hasn't gone yet and stands before them.
    OrphansComeBeforeTheirParentGoes => [
        "carrick-ladder a_sleeper_gets_the_parent_before_its_orphans"
        says "in the order in which they came"];
    /// A process sees that it has no child left, and leaves in the next hold of the lock. In between it gets an orphan, whose
    /// number nobody gets back.
    LeavesAfterItsLastLook => ["carrick-guest-linux family::tests::two_that_leave_at_once"
        says "whose number is taken"];
    /// A parent leaves process 1 more children than go in one hold of the lock. Process 1 forks in between, and its new child
    /// stands in the middle of them.
    OrphansStandApart => ["carrick-guest-linux family::tests::a_fork_beside_many_orphans"
        says "whom a wait takes"];
    /// A parent has waited for its child, and nobody gets the child's number again.
    NumberStaysTaken => ["carrick-ladder the_first_child" says "a number is still taken"];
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
    /// The same, but it has got all its memory before it looks at the first one.
    CopyInManyHolds => ["carrick-guest-linux descriptors::tests::a_file_on_the_move_is_in_every_copy"
        says "a child has lost a file"];
    /// What has close-on-exec stays open.
    ExecClosesNothing => ["carrick-guest-linux descriptors::tests::an_exec_closes_only_what_asked"
        says "open after an exec"];
}
