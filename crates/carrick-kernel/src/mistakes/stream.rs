//! What can go wrong in `stream.rs`, and who notices.
carrick_wire::mistakes! {
    /// A stream sends the first bytes, and nobody waits for the next ones.
    StreamSendsOnce => ["carrick-ladder a_full_stream_makes_the_writer_wait"
        says "nobody tells the host about a stream"];
    /// The last program has let go of a stream, and nobody tells the host.
    CloseForgotten => ["carrick-ladder the_first_line" says "SLOT: the machine is over"];
    /// `Open` or `Close` has been answered, and its slot isn't back.
    ControlSlotLost => ["carrick-ladder the_first_line"
        says "SLOT: a stream went while a request was out for it"];
    /// What goes to the host always begins where the buffer does, however much has gone already.
    SendsFromTheStart => ["carrick-ladder a_full_stream_makes_the_writer_wait"
        says "no more than the ring holds: BadSlot"];
    /// A stream got fewer frames than it had asked for, and doesn't look how many. It writes behind them.
    ARingLongerThanItsBuffer => ["carrick-ladder a_stream_in_memory_that_is_all_in_pieces"
        says "more than its buffer"];
    /// It looks only whether it got a single one. If it got some, it takes them for all.
    OnlyOnePageIsShort => ["carrick-ladder a_stream_as_long_as_the_longest_run"
        says "more than its buffer"];
    /// The host has a request, and doesn't hear that more has come since.
    WritesInSilence => ["carrick-ladder what_comes_meanwhile_needs_no_request"
        says "it doesn't find the second line"];
    /// A writer says how much there is once it has let go of the lock. Another one may have come and gone meanwhile, and
    /// has said more.
    CountsOutsideTheLock => ["carrick-ladder the_count_never_goes_back"
        says "somebody has put a lower number there"];
    /// The host takes no more, and the program never hears of it.
    HostErrorForgotten => ["carrick-ladder a_closed_host_end_is_an_error_and_no_hang"
        says "it is still waiting for the kernel"] only_waits 1;
    /// A job doesn't look whether the host has the bytes.
    TakenDoesntCount => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// The host takes a part, and all that it was asked to take counts as gone.
    TakenNotCounted => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// A job that has written nothing is reported before the host has opened its streams.
    ReportBeforeTheOpen => ["carrick-ladder a_report_waits_for_the_open"
        says "is over, and an `Open` of it isn't answered"];
    /// The host takes none of the bytes and says that it's closed, and the kernel takes that for nonsense.
    ClosedTakesSomething => ["carrick-ladder a_host_that_takes_nothing"
        says "SLOT: the host took no bytes, and doesn't say why"];
    /// The host never opened a stream, and is asked to close it.
    CloseUnknown => ["carrick-ladder an_open_that_the_host_refuses" says "the host knows no such stream"];
    /// A `Close` says how many requests came before it, and leaves out those that brought bytes.
    ACloseForgetsTheSends => ["carrick-ladder the_last_end_closes_after_the_bytes"
        says "requests about it have come before its `Close`"];
    /// The host closes its end while somebody copies, and those bytes stay queued.
    WroteAfterBroken => ["carrick-ladder a_host_that_closes_beside_a_writer"
        says "the host takes no more, and gets more"];
    /// Two writers copy into the same room.
    NoTurnForWriters => [
        "carrick-ladder the_count_never_goes_back" says "the lines are wrong",
        "carrick-ladder only_one_copies_at_a_time" says "other bytes came out"];
    /// A writer goes on as soon as one byte is free, and the rest of its line comes later.
    AByteIsRoomEnough => ["carrick-ladder a_line_waits_until_all_of_it_fits" says "a line is torn"];
    /// It writes only up to the end of the ring, and gives its turn back there.
    StopsAtTheEndOfTheRing => ["carrick-ladder a_line_waits_until_all_of_it_fits" says "a line is torn"];
    /// Whoever wants less room goes past a writer that waits for more.
    NobodyWaitsBehindTheFirst => ["carrick-ladder a_page_beside_a_flood_of_lines"
        says "the page doesn't come right after the child's turn"];
    /// It is killed while it waits for room, and nobody else ever writes.
    KilledWriterKeepsItsTurn => ["carrick-ladder a_turn_that_ends_without_room"
        says "the child never got its turn"];
    /// The host closes its end, whoever waited for room hears of that, and nobody behind it does.
    BrokenKeepsTheTurn => ["carrick-ladder a_turn_that_ends_without_room"
        says "one of the two still waits"];
    /// A write that mustn't wait hears that there is no room, only because somebody else is just copying.
    AnotherWriterLooksFull => ["carrick-ladder a_write_that_mustnt_wait_beside_a_copy" says "its line is lost"];
    /// It waits as long as another writer does, and that one waits for the host.
    WaitsForWhoeverWaits => ["carrick-ladder a_write_that_mustnt_wait_beside_one_that_waits"
        says "one CPU should be at"];
    /// A short write runs into a hole, and the bytes before it go.
    HalfALineGoes => ["carrick-ladder a_line_that_faults_halfway" says "half a line has gone",
        "carrick-ladder a_write_stops_at_a_hole" says "carrick's answers to"];
    /// `poll` calls a stream writable as long as one more byte goes in. A pipe of Linux needs room for 4096.
    AByteLooksLikeRoom => ["carrick-ladder a_look_at_a_stream"
        says "a look with 4095 bytes free"];
    /// The host has refused a stream, and `poll` doesn't say so.
    LooksUnbroken => ["carrick-ladder a_look_at_a_broken_stream" says "a look at it"];
    /// The host takes no more, and a write that mustn't wait hears that there is no room yet. So it tries for ever.
    BrokenLooksFull => ["carrick-guest-linux calls::a_full_output_that_nobody_reads" says "nobody reads"];
    /// A long write faults halfway, and nobody hears what had gone before.
    PartialCopyLost => ["carrick-ladder a_write_that_faults_halfway"
        says "the program didn't hear that its bytes are gone"];
    /// The last program has let go of a stream, and it's closed at once, with bytes still queued.
    ClosesBeforeTheBytes => ["carrick-ladder the_last_end_closes_after_the_bytes"
        says "the stream closed without its last bytes"];
    /// There is no memory for a stream, and its number is lost.
    IdLeaksOnFailure => ["carrick-ladder no_memory_for_a_launch_is_reported"
        says "SLOT: the machine is over, and not every slot is back"];
    /// There is no memory for the page that a program writes from, so it ends. Nobody else can write to that stream.
    NoMemoryKeepsTheTurn => ["carrick-ladder memory_may_run_out_anywhere" says "again at Write: it still ran for"] only_waits 1;
    /// The same, and it's the kernel that never goes on. It has the one lock then, so nobody can end anything any more.
    TheKernelHangs => ["carrick-ladder memory_may_run_out_anywhere" says "again at Write: it still ran for"] only_waits 2;
    /// A program is killed while it copies, and leaves without a word. Nobody else can write to that stream.
    KilledWriterKeepsTheRoom => ["carrick-ladder a_killed_writer_leaves_its_room"
        says "the child never got its turn"];
    /// A channel asks for bytes before anybody has wanted some. The host may take them from a terminal, and nobody here reads
    /// them.
    AsksBeforeAnybodyReads => ["carrick-kernel stream::inbox::tests::nobody_asks_before_somebody_wants"
        says "nobody has wanted anything",
        "carrick-ladder nobody_asks_before_somebody_reads" says "nobody has read since"];
    /// Somebody wants bytes while the host already looks for some, and that counts as another wish.
    WantsMoreThanItsAnswer => ["carrick-kernel stream::inbox::tests::nobody_asks_before_somebody_wants"
        says "nobody has read those"];
    /// A program reads a byte at a time, and the host brings as few each time.
    AsksForAByteOfRoom => ["carrick-kernel stream::inbox::tests::half_the_ring_is_free_or_nobody_asks"
        says "there is room for 3 of 8"];
    /// A program counts its input until there is enough, and never reads. Half a ring is there, and nobody asks for more.
    TheCountEndsAtHalf => ["carrick-kernel stream::inbox::tests::whoever_counts_gets_more" says "17 are there"];
    /// The same program, and nobody asks for more as soon as there is one byte.
    OneByteIsEnoughToCount => ["carrick-ladder the_count_goes_on_without_a_read" says "how often it asks for bytes"];
    /// A `poll` finds a byte, and the host is asked for more, though maybe nobody wants any.
    ALookAsksForMore => ["carrick-ladder the_count_goes_on_without_a_read" says "a `poll` that found a byte asks for more"];
    /// The program can't tell a broken input from one that is over, and takes half a file for all of it.
    AnErrorLooksLikeTheEnd => ["carrick-kernel stream::inbox::tests::an_error_never_looks_like_the_end"
        says "left: Over"];
    /// The host says that it's over, and the last bytes are still in the ring.
    TheEndBeforeTheBytes => ["carrick-kernel stream::inbox::tests::the_bytes_come_before_the_end"
        says "left: Over"];
    /// Somebody hears that the input is over, and the next one asks the host again.
    TheEndComesOnce => ["carrick-ladder the_end_stays" says "it asks for what comes behind the end"];
    /// A program reads before the host has opened its input.
    AsksBeforeItIsOpen => ["carrick-ladder nobody_asks_before_somebody_reads"
        says "the host knows no such stream"];
    /// Nobody tells the host that a program waits for bytes.
    AReaderWantsNothing => ["carrick-ladder a_million_bytes_in_few_requests" says "how often it asks for bytes"];
    /// It is killed while it waits for bytes, and nobody else ever reads.
    AKilledReaderKeepsItsTurn => ["carrick-ladder a_reader_is_killed_and_the_next_gets_its_bytes"
        says "it never got its turn"];
    /// It is killed while it copies, and nobody else ever reads.
    AKilledCopyKeepsTheTurn => ["carrick-ladder only_one_copies_at_a_time" says "the second one never got its turn"];
    /// Two readers copy the same bytes.
    NoTurnForReaders => ["carrick-ladder only_one_copies_at_a_time" says "both copy out of the ring at once"];
    /// A program's buffer is bad, and the bytes are gone.
    AFaultTakesTheBytes => ["carrick-ladder a_read_that_faults" says "left:",
        "carrick-ladder a_read_with_memory_for_one_page" says "how it ended",
        "carrick-ladder a_readv_with_memory_for_one_page" says "how it ended"];
    /// There is no memory for the second page of a buffer, and the program hears that all bytes have come.
    NoMemoryCountsTheRest => ["carrick-ladder a_read_with_memory_for_one_page" says "how it ended",
        "carrick-ladder a_readv_with_memory_for_one_page" says "how it ended"];
    /// There is no memory for the second page of a buffer, and the stream returns a partial count instead of `NoMemory`.
    NoMemoryAnswersAPart => ["carrick-ladder a_read_with_memory_for_one_page" says "how it ended",
        "carrick-ladder a_readv_with_memory_for_one_page" says "how it ended",
        "carrick-ladder a_write_with_memory_for_one_page" says "no memory during a write returned a partial count"];
    /// A reader or writer is killed after copying its first page, and the stream returns a partial count instead of `Killed`.
    AKilledCopyAnswersAPart => ["carrick-ladder a_read_killed_in_the_middle_of_a_copy"
        says "a killed copy returned a partial count",
        "carrick-ladder a_write_killed_in_the_middle_of_a_copy"
        says "a killed copy returned a partial count"];
    /// A reader ends on page 2 (from no memory or a kill), and the page it had already copied stays in the ring for another reader.
    ADeadReaderLeavesItsBytes => ["carrick-ladder a_read_with_memory_for_one_page" says "how it ended",
        "carrick-ladder a_readv_with_memory_for_one_page" says "how it ended",
        "carrick-ladder a_read_killed_in_the_middle_of_a_copy"
        says "dead reader's page came twice"];
    /// A read has copied three good bytes and then none, and says three. On Linux it has read nothing.
    AFaultCountsEachByte => ["carrick-ladder a_program_reads_its_input" says "how often it asks for bytes"];
    /// A read counts as many bytes as it asked for, and fewer were there.
    AReaderTakesWhatItAskedFor => ["carrick-ladder nobody_asks_before_somebody_reads"
        says "more was read than there is"];
    /// A read that mustn't wait stands behind one that waits for the host.
    WaitsForAnotherReader => ["carrick-ladder a_read_that_mustnt_wait_beside_one_that_waits"
        says "one CPU should be at"];
    /// A `Close` says how many requests came before it, and leaves out those for bytes.
    ACloseForgetsTheRecv => ["carrick-ladder a_close_overtakes_a_recv"
        says "requests about it have come before its `Close`"];
    /// The host hears that a program is over, and still has its `Recv`. What somebody types then is lost.
    TheEndLeavesARecvOut => ["carrick-ladder an_end_leaves_no_recv_out"
        says "it ends, and its `Recv` is still out"];
    /// A launch fails, and the host hears of that before it hears of the program's input. `FailsBeforeTheOpens` is the same for
    /// all streams.
    FailsBeforeTheInputIsOpen => ["carrick-ladder a_launch_that_fails_beside_a_slow_input"
        says "is over, and an `Open` of it isn't answered"];
    /// A failed launch waits only for `Open` on its outputs instead of waiting for `Close` to be answered.
    FailedOutputReportsBeforeClose => [
        "carrick-kernel model::launches::many::load_fails_output" says "Report arrived too early",
        "carrick-kernel model::launches::ships::load_fails_output" says "Report arrived too early",
        "carrick-ladder a_failed_launch_closes_its_streams_before_reporting_on_one_cpu"
            says "arrived before Close was answered",
        "carrick-ladder a_failed_launch_closes_its_streams_before_reporting_on_two_cpus"
            says "arrived before Close was answered"];
    /// A failed launch reports `NotStarted` once `Close` (or a refused `Open`) is answered, before the
    /// channel has given back its stream number and ring buffer.
    FailedLaunchReportsBeforeStreamFreed => [
        "carrick-kernel model::launches::many::refused_open_frees_stream_before_report"
            says "stream 0 still in use when NotStarted arrived",
        "carrick-kernel model::launches::ships::refused_open_frees_stream_before_report"
            says "stream 0 still in use when NotStarted arrived"];
    /// Nobody closes an input before the host has brought bytes, which may be never.
    ACloseWaitsForTheRecv => ["carrick-ladder a_close_overtakes_a_recv" says "it closes its input"];
    /// Once a CPU has heard that a stream is closed, the kernel expects nothing more about it. But another CPU may still have the answer
    /// to a `Recv`.
    NothingComesAfterTheClose => ["carrick-ladder either_cpu_hears_last_of_an_input"
        says "SLOT: an answer came after that of the `Close`"];
    /// `poll` finds nothing in an input, and nobody asks the host for some. So it never finds anything.
    ALookAsksForNothing => [
        "carrick-ladder a_program_reads_its_input" says "how often it asks for bytes",
        "carrick-ladder a_program_counts_its_input" says "how often it asks for bytes"];
    /// Somebody waits for an input's bytes and takes it that the host has been asked already. If somebody else has read those, nobody has.
    WhoeverWaitsHasAsked => ["carrick-ladder a_wait_for_bytes_asks_the_host" says "how often it asks for bytes"];
    /// Each one that begins to wait for bytes says that this is new. So the gate looks at all who wait there already, each time.
    EveryWishIsNew => ["carrick-kernel stream::inbox::tests::a_wish_is_new_only_once" says "one after the other"];
}
