//! What can go wrong in `files.rs`, and who notices.
carrick_wire::mistakes! {
    /// `close_range` takes `CLOSE_RANGE_UNSHARE` and does nothing for it. So the other threads lose their files too.
    ACloseRangeNeverUnshares => ["carrick-ladder cases_that_run_already_n_r" says "one_table-unshared: not as on Linux"];
    /// `readv` without any bytes looks at what it would read from.
    NoBytesOfAFolder => ["carrick-guest-linux read::tests::a_seek_says_where_it_goes" says "no pieces of a folder"];
    /// `readv` stops once it has read a page.
    AReadEndsWithAPage => ["carrick-ladder one_read_fills_many_buffers" says "how one process with both ends of a pipe ended"];
    /// A program without file locks still gets to them through `fcntl`.
    LocksStayReachable => ["carrick-guest-linux calls::locks_go_with_their_feature" says "without file locks"];
    /// `dup3` finds that a descriptor is bad before it looks at the flags.
    DescriptorsBeforeTheFlags => ["carrick-guest-linux calls::the_first_mistake_counts"
        says "Linux's order"];
    /// `F_DUPFD` from the limit on answers EMFILE, as if a number there might be free later.
    NoSuchNumberIsNoneFree => ["carrick-guest-linux calls::the_first_mistake_counts"
        says "Linux's order"];
    /// A list of more than 2 MiB has no place, because all of it has to lie in one piece.
    AListEndsAt2MiB => ["carrick-ladder every_listed_program_ran" says "manyfiles: OutputMismatch"];
    /// Memory ends in the middle of a long list, and nobody hears that the rest of it has no place.
    ALongListIsCutShort => ["carrick-guest-linux long_list::tests::no_memory_for_a_long_list"
        says "a list, Only("];
    /// A program gives advice about less than nothing, and doesn't hear that this is a mistake.
    AnyLengthWillDo => ["carrick-guest-linux files::tests::advice_is_taken_or_refused" says "less than nothing"];
    /// A fork copies a long table of descriptors without a break, and nobody else gets its CPU meanwhile.
    ALongForkNeverBreathes => ["carrick-ladder a_long_fork_gives_way"
        says "a long fork gives way"];
    /// A `poll` that would have to wait says that nothing is ready, as if its time were up.
    PollNeverWaits => ["carrick-ladder poll_lists::a_poll_of_several_sleeps_until_one_comes"
        says "the first one's bytes come",
        "carrick-ladder poll_lists::a_descriptor_goes_while_somebody_polls_it" says "nobody has come to place"];
    /// A wake says "look again". Here it's the answer, and somebody else has read the byte meanwhile.
    AWakeIsAnAnswer => ["carrick-ladder poll_lists::a_poll_of_several_sleeps_until_one_comes"
        says "somebody else has the byte before it looks",
        "carrick-ladder n12_ends_as_on_linux" says "nothing is ready at the new counter, and a poll finds 0"];
    /// Nobody hears that the other side has gone, unless they have asked for it.
    HupHasToBeAsked => ["carrick-ladder polls::a_poll_sleeps_until_something_comes"
        says "somebody waits for bytes or room, and not for the end"];
    /// `ppoll` has no time to wait, and never lets a signal through.
    ALookForgetsItsSet => ["carrick-ladder poll_lists::a_look_with_a_set_lets_a_signal_through"
        says "a wait takes them in the order"];
    /// A process stops in the middle of a `poll` and goes on, and the time of the call begins anew.
    AStopGivesAPollItsTimeAgain => ["carrick-ladder poll_lists::a_stop_leaves_the_time_of_a_poll_as_it_was" says "a tick too late"];
    /// A process stops in the middle of a `ppoll`, and the time of the call goes on meanwhile, as that of a `poll` does.
    ATimeGoesOnInAStop => ["carrick-ladder poll_lists::a_stop_holds_up_the_time_of_a_ppoll" says "too early"];
    /// The same for `select`. Only `ppoll` and `pselect6` stand still with their process.
    ASelectsTimeGoesOnInAStop => ["carrick-ladder selects::a_stop_holds_up_the_time_of_a_select" says "too early"];
    /// A `ppoll` without a time goes on behind a stop with the mask of the call, and isn't made again.
    OnlyATimeStandsStill => ["carrick-ladder cuts::a_stop_gives_a_signal_to_a_call_that_holds_it_back" says "nobody has come to place 1"];
    /// A handler ends a `ppoll` whose process stood meanwhile, and what is left of the time is measured only then.
    AHandlersStopCounts => ["carrick-ladder poll_lists::a_stop_holds_up_the_time_of_a_ppoll" says "how the parent ended"];
    /// A `ppoll` can't write what is left of its time, and is made again behind a stop all the same.
    ACallBegunAgainHasItsWholeTime => [
        "carrick-ladder selects::a_time_that_nobody_may_write_ends_a_call_behind_a_stop" says "ppoll: how the parent ended"];
    /// `ppoll` says that all of its time is left, however long it slept.
    APollSaysItsWholeTime => ["carrick-ladder poll_lists::a_wake_leaves_the_time_as_it_was"
        says "how the parent ended"];
    /// A `poll` with a time limit sleeps as if it had none.
    ATimeLimitIsForEver => ["carrick-ladder poll_lists::the_time_of_a_poll_ends_with_its_tick"
        says "a tick too late"];
    /// An open file has both ends of a pipe with a name, and a `poll` for room sleeps where only bytes come.
    APollWaitsAtOneEnd => ["carrick-guest-linux polls::tests::a_poll_waits_at_each_end" says "assertion `left == right` failed: how many ends it waits at"];
    /// Nobody wants an input's bytes, and its end can't show before they are read. A `poll` waits for that end all the same.
    AnyPollOfAnInputWaits => ["carrick-ladder polls::what_no_poll_can_wait_for_yet" says "how it ended"];
    /// `ppoll` has no time to wait, and still asks each gate, as if it could sleep. So a line that nobody can wait for yet is ENOSYS.
    AMereLookSleeps => ["carrick-ladder polls::a_look_with_a_set_waits_for_nothing" says "a look of ppoll with a set"];
    /// Somebody closes a descriptor just before a `poll` sleeps, and it sleeps without that line.
    WhatIsClosedIsForgotten => ["carrick-guest-linux polls::tests::a_descriptor_goes_before_the_sleep"
        says "nobody hears that it has gone"];
    /// Something comes just as the time of a `poll` ends, and the call says that nothing did.
    WhoeverIsLateFindsNothing => ["carrick-ladder poll_lists::a_byte_comes_as_the_time_ends" says "the byte is there"];
    /// The time of a `ppoll` is over, and from then on the program holds back what it wanted only for the call.
    ATimeOutKeepsTheSet => ["carrick-ladder poll_lists::the_time_of_a_poll_ends_with_its_tick" says "a tick too late"];
    /// The same after ENOMEM.
    NoMemoryKeepsTheSet => ["carrick-ladder poll_lists::no_memory_for_a_long_poll"
        says "ENOMEM, and the old set"];
    /// The end of a pipe has `O_NONBLOCK`, and a `poll` of it doesn't wait. A program that waits with `poll` and then reads would run in
    /// circles.
    APollMindsItsFlag => ["carrick-ladder polls::a_poll_sleeps_until_something_comes" says "and its reads don't wait"];
    /// `ppoll` sleeps, and holds back what the program does. So a shell that reads a line hears no SIGTERM.
    APollForgetsItsMask => ["carrick-ladder polls::a_poll_lets_a_signal_through" says "a signal comes before the sleep"];
    /// A handler with `SA_RESTART` ends a `poll`, and that is made again. No kernel of Linux does so.
    APollIsMadeAgain => ["carrick-ladder polls::a_handler_ends_a_poll" says "Poll, with SA_RESTART",
        "carrick-ladder s3_ends_as_on_linux" says "a signal has come, and it says 1"];
    /// A handler ends a `poll`, and the list still says what the program had there before.
    ACutPollTellsNothing => ["carrick-ladder polls::a_handler_ends_a_poll" says "Poll, with SA_RESTART"];
    /// `pselect6` looks at its time before it knows where its signals are. So a program with two mistakes hears of the other one.
    TheTimeIsReadFirst => ["carrick-ladder cases_that_run_already_s" says "select-signals: not as on Linux"];
    /// `select` of an input for what is special there says ENOSYS, because nobody has written how to wait for its end alone.
    WhatNeverComesIsUnwritten => ["carrick-ladder selects::what_never_comes_holds_nobody_up"
        says "how it ended"];
    /// The last reader of a pipe goes, and `select` doesn't put its writing end into the set to read, where Linux has it.
    WhoeverReadsHearsNoError => ["carrick-ladder selects::a_select_sleeps_until_something_comes" says "the last reader goes"];
    /// A handler ends a `select`, and its sets are empty then, as `poll`'s list is.
    ACutSelectEmptiesItsSets => ["carrick-ladder selects::a_handler_ends_a_select" says "23, flags 0"];
    /// `select` goes by the bits above its first argument too.
    SelectReadsWholeWords => ["carrick-ladder selects::a_select_goes_by_its_first_argument" says "below 3"];
    /// `select` hears EBADF of a closed descriptor far above the last one that is open.
    ASelectLooksPastTheLast => ["carrick-ladder selects::a_select_goes_by_its_first_argument" says "only the first is open"];
    /// A `select` of hundreds of descriptors never gives way.
    ALongSelectNeverBreathes => ["carrick-ladder selects::a_long_select_gives_way" says "a long select gives way"];
    /// Somebody closes a descriptor while a `select` sleeps at it, and that says EBADF at the end.
    ALaterCloseIsAnError => ["carrick-ladder selects::a_descriptor_goes_while_somebody_selects_it" says "code: 3"];
    /// `FIONREAD` says that nothing of an input is there, however much is.
    AnInputIsNeverCounted => ["carrick-ladder a_program_counts_its_input" says "how often it asks for bytes"];
    /// `ioctl` with `FIONBIO` sets `O_NONBLOCK`, and clears what else `F_SETFL` has set.
    FionbioForgetsTheRest => ["carrick-guest-linux files::tests::ioctl_says_what_linux_said" says "waits no more, and still appends"];
    /// The host has input for a program, and the program gets the null device.
    NobodyHandsTheInputOver => ["carrick-ladder a_program_reads_its_input" says "how often it asks for bytes"];
    /// The host can't say what comes next in an input, and the program hears EPIPE, as if it had written.
    ABrokenInputIsAPipe => ["carrick-ladder an_input_that_the_host_refuses" says "how it ended"];
    /// `ppoll` writes a time of `{0, 0}` back to the program, though Linux never does.
    ALookWritesItsTime => ["carrick-ladder ppoll_with_zero_time_leaves_its_time_alone"
        says "a child without memory is killed, and the first one hears so"];
    /// `ppoll` with a non-zero time skips the write-back when looking at the list fails with EINVAL or EFAULT.
    AnErrorKeepsTheTime => ["carrick-ladder ppoll_with_nonzero_time_writes_it_back"
        says "ppoll with 5s (too many descriptors)"];
    /// `ioctl(FIOCLEX)` checks that the descriptor isn't `O_PATH` and sets close-on-exec in two separate holds.
    IoctlLooksUpTwice => ["carrick-guest-linux files::tests::one_lookup::ioctl_cloexec_does_not_mark_replaced_opath"
        says "O_PATH descriptor marked close-on-exec by ioctl"];
    /// `fcntl(F_GETFD)` looks up the descriptor twice across two separate holds, holding the file open in between.
    FcntlGetFdLooksUpTwice => ["carrick-guest-linux files::tests::one_lookup::fcntl_getfd_looks_up_once"
        says "fcntl(F_GETFD) held file open after close"];
    /// `fcntl(F_SETFD)` looks up the descriptor twice across two separate holds, holding the file open in between.
    FcntlSetFdLooksUpTwice => ["carrick-guest-linux files::tests::one_lookup::fcntl_setfd_looks_up_once"
        says "fcntl(F_SETFD) held file open after close"];
    /// `fcntl(F_DUPFD*)` looks up the source descriptor in one hold and inserts the duplicate in a second hold.
    FcntlDupLooksUpTwice => ["carrick-guest-linux files::tests::one_lookup::fcntl_dupfd_looks_up_once"
        says "F_DUPFD returned EMFILE after fd was closed"];
    /// `fcntl(F_GETFL)` forgets `O_APPEND`.
    GetFlForgetsAppend => ["carrick-ladder fixed_seeds_match_linux" says "fixed seed mismatch" only_on "github"]
        only_on "x86_64";
    /// `read` looks up its descriptor number again after waiting, reading from a newly opened pipe.
    ReadLooksUpFdAgain => ["carrick-ladder meetings::a_call_keeps_its_file_after_close_and_reuse"
        says "the read got a byte from the new pipe",
        "carrick-ladder s8_ends_as_on_linux" says "it reads from the wrong pipe: 2"];
    /// `read` checks the buffer address before rejecting reads from a non-readable file (epoll set, pidfd).
    ReadChecksAddressBeforeNonReadable => ["carrick-ladder programs_from_the_manuals" says "proc_stat-writev: not as on Linux"];
    /// `readv` reads the `iovec` list before rejecting reads from a non-readable file (epoll set, pidfd).
    ReadvReadsListBeforeNonReadableCheck => ["carrick-ladder programs_from_the_manuals" says "proc_stat-writev: not as on Linux"];
}
