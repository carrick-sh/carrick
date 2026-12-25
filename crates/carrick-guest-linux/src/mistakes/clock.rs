//! What can go wrong in `clock.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks for a clock that there isn't, and has no place for the time either. It hears of the place.
    ABadClockIsABadAddress => [
        "carrick-ladder a_bad_clock_comes_before_a_bad_place" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "clocks: not as on Linux"];
    /// A program asks how long it has worked, and hears what time it is.
    AnyTimeIsCpuTime => ["carrick-ladder a_clock_that_nobody_counts_is_unwritten" says "how the parent ended"];
    /// A coarse clock says that it's as fine as any other.
    EveryClockIsFine => [
        "carrick-ladder a_clock_says_how_fine_it_is" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "clocks: not as on Linux"];
}
