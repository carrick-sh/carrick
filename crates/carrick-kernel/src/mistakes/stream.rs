//! What can go wrong in `stream.rs`, and who notices.
carrick_wire::mistakes! {
    /// A stream sends the first bytes, and nobody waits for the next ones.
    StreamSendsOnce => ["carrick-ladder a_full_stream_makes_the_writer_wait"
        says "nobody sends what a stream may have"];
    /// The last program has let go of a stream, and nobody tells the host.
    CloseForgotten => ["carrick-ladder the_first_line" says "SLOT: the machine is over"];
    /// `Open` or `Close` has been answered, and its slot isn't back.
    ControlSlotLost => ["carrick-ladder the_first_line"
        says "SLOT: a stream went while a request was out for it"];
    /// What goes to the host always begins where the buffer does, however much has gone already.
    SendsFromTheStart => ["carrick-ladder a_full_stream_makes_the_writer_wait"
        says "the program's output is wrong"];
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
    /// The host closes its end while somebody copies, and those bytes stay queued.
    WroteAfterBroken => ["carrick-ladder a_host_that_closes_beside_a_writer"
        says "the host takes no more, and gets more"];
    /// Two writers copy into the same room.
    NoTurnForWriters => ["carrick-ladder two_writers_keep_their_lines_whole"
        says "two writers got in each other's way"];
    /// A write faults halfway, and nobody hears what had gone before.
    PartialCopyLost => ["carrick-ladder a_write_that_faults_halfway"
        says "the program didn't hear that its bytes are gone"];
    /// The last program has let go of a stream, and it's closed at once, with bytes still queued.
    ClosesBeforeTheBytes => ["carrick-ladder the_last_end_closes_after_the_bytes"
        says "the stream closed without its last bytes"];
    /// There is no memory for a stream, and its number is lost.
    IdLeaksOnFailure => ["carrick-ladder no_memory_for_a_launch_is_reported"
        says "SLOT: the machine is over, and not every slot is back"];
    /// A program is killed while it copies, and leaves without a word. Nobody else can write to that stream.
    KilledWriterKeepsTheRoom => ["carrick-ladder a_killed_writer_leaves_its_room"
        says "the child never got its turn"];
}
