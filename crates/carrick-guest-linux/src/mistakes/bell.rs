//! What can go wrong in `bell.rs`, and who notices.
carrick_wire::mistakes! {
    /// A read of a timerfd says that it has come once, however often it has.
    OnlyOneTimeIsCounted => [
        "carrick-guest-linux bells::many::a_late_ring_beside_a_read" says "by 12",
        "carrick-ladder timerfds::one_that_nobody_reads_rings_once" says "how it ended"];
    /// Nobody tells the clock when it comes next.
    NobodySetsTheClock => ["carrick-ladder timerfds::one_that_nobody_reads_rings_once" says "how often it rings"];
    /// A clock rings for a time that a program has changed meanwhile, and that counts for the new one.
    AnOldBellRings => ["carrick-guest-linux bells::many::a_ring_beside_a_later_time" says "it rang for a time that was gone"];
    /// Its last descriptor has gone, and it goes on waiting for its time. Until then nobody can use its memory again.
    ABellOutlivesItsFile => [
        "carrick-guest-linux bells::many::a_late_ring_beside_a_read" says "O4: a gate went away while something waited for it",
        "carrick-ladder timerfds::a_timer_goes_with_its_file" says "what is left"];
    /// Somebody sleeps until one comes. The check of an idle machine hears that something waits, and nobody says what.
    NobodyShowsABell => ["carrick-ladder timerfds::whoever_waits_for_a_timer_goes_on" says "objects wait that nobody shows"];
}
