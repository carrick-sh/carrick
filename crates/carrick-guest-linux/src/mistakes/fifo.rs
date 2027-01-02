//! What can go wrong in `fifo.rs`, and who notices.
carrick_wire::mistakes! {
    /// Two open a pipe at once, and each makes one. So each waits at its own, and nobody ever comes there.
    EachMakesItsOwnPipe => ["carrick-guest-linux fifos::ships::two_open_at_once" says "a thread sleeps for ever"];
    /// Whoever opens it finds a pipe, and doesn't count. Somebody else closes the file, and as the last one they take the pipe away from everybody.
    AnOpenDoesntCount => ["carrick-guest-linux fifos::ships::one_goes_as_another_comes" says "FIFO: somebody leaves who never came"];
    /// The last one has closed it, and the pipe stays at its file, with the bytes in it.
    APipeStaysAfterItsLastEnd => ["carrick-guest-linux fifos::ships::one_after_the_other" says "nobody has it open, and its pipe is still there"];
    /// Whoever has both ends closes the one that writes, and somebody seems to read there for ever.
    BothEndsCloseOnlyOne => ["carrick-guest-linux fifos::ships::one_after_the_other" says "assertion `left == right` failed: both readers have gone"];
    /// An `open` ends with an error or by a signal, and counts for ever.
    ARefusedOpenStillCounts => ["carrick-guest-linux fifos::ships::one_who_waits_is_killed" says "nobody has it open, and its pipe is still there",
        "carrick-guest-linux fifos::ships::one_after_the_other" says "nobody has it open, and its pipe is still there"];
}
