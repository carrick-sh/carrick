//! What can go wrong in `clock.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks for a clock that there isn't, and has no place for the time either. It hears of the place.
    ABadClockIsABadAddress => [
        "carrick-ladder a_bad_clock_comes_before_a_bad_place" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "clocks: not as on Linux"];
    /// A program asks how long all its threads have worked, and hears it only of the one that asks.
    TheProcessHearsItsThread => ["carrick-ladder threads::a_thread_that_has_gone_has_worked" says "how the first thread ended"];
    /// A program asks how long another one has worked, and hears what time it is.
    AnyTimeIsCpuTime => ["carrick-ladder only_a_cpu_makes_time" says "how the parent ended"];
    /// One kind of clock is for the program's own instructions. It shows what the kernel has done for it, too.
    EveryCpuClockHasItAll => ["carrick-guest-linux clock::tests::one_kind_of_clock_has_only_the_programs_part" says "what each kind shows"];
    /// A coarse clock says that it's as fine as any other.
    EveryClockIsFine => [
        "carrick-ladder a_clock_says_how_fine_it_is" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "clocks: not as on Linux"];
    /// `gettimeofday` has no place for the time zone, and a program doesn't hear the time either.
    TheZoneComesFirst => [
        "carrick-ladder a_bad_place_for_the_zone_keeps_the_time" says "how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "clocks-older: not as on Linux"];
    /// `time` answers what time it is, and leaves the place that it was given as it was.
    TheTimeIsOnlyAnswered => ["carrick-ladder the_older_calls_show_the_wall_clock" says "how the parent ended"];
}
