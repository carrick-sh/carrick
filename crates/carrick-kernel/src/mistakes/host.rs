//! What can go wrong in `host.rs`, and who notices.
carrick_wire::mistakes! {
    /// Each way out of the kernel rings for the host, whether there is anything for it or not.
    RingsForNothing => [
        "carrick-ladder the_first_line" says "it rings when there is nothing",
        "carrick-ladder hello_makes_exactly_these_requests" says "it rings when there is nothing",
        "carrick-ladder a_write_to_an_idle_stream_is_one_trip" says "a write costs more than one request and one trip",
        "carrick-ladder a_fork_costs_exactly_this" says "calls to the host for"];
    /// The kernel calls the host, and doesn't count it. So whoever reads only its own counts finds nothing wrong.
    ABellIsntCounted => ["carrick-ladder a_fork_costs_exactly_this"
        says "how often the kernel says that it has called the host",
        "carrick-ladder whoever_gives_up_hears_how_it_stood" says "nobody says that we have heard each bell"];
    /// Each request rings for itself, though more of them come at once.
    EachRequestRings => [
        "carrick-ladder the_trips_of_one_line" says "trips to the host",
        "carrick-ladder hello_makes_exactly_these_requests" says "trips to the host"];
    /// The host may have stopped looking, and nobody tells it that there is more.
    NobodyRings => ["carrick-ladder the_first_line" says "the kernel wasn't up in"] only_waits 0;
    /// A stream's last slot is the next one's first.
    StreamsShareASlot => ["carrick-kernel host::tests::every_stream_has_slots_of_its_own"
        says "has two owners, and one is 1"];
    /// The host claims to have moved bytes for a request that has none.
    BytesForNothingPass => [
        "carrick-ladder an_open_that_moves_bytes_stops_the_kernel" says "passes, and should stop",
        "carrick-ladder a_report_that_moves_bytes_stops_the_kernel" says "passes, and should stop"];
    /// An error for a report or a `Close` is thrown away.
    RefusedReportPasses => [
        "carrick-ladder a_report_that_is_refused_stops_the_kernel" says "passes, and should stop",
        "carrick-ladder a_close_that_is_refused_stops_the_kernel" says "passes, and should stop"];
}
