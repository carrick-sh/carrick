//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The loader keeps a trace ring for the first CPU only, so the second writes into whatever comes
    /// after it.
    RingsForOneCpu => ["carrick-machine the_loader_keeps_its_places_apart" says "place 4 for"];
    /// A kick interrupts the CPU, and only then says why. The CPU looks in between and goes on.
    KickBeforeItsReason => ["carrick-machine kick_before_listen_is_kept_and_stop_clears_target"
        says "the CPU is out, and nobody had asked for that"];
    /// A CPU can't be made, and the others go on waiting for it.
    AbortTellsNobody => ["carrick-machine roster::tests::one_failed_bind_stops_all"
        says "nobody told it"];
}
