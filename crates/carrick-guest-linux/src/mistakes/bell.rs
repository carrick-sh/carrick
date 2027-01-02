//! What can go wrong in `bell.rs`, and who notices.
carrick_wire::mistakes! {
    /// A read of a timerfd says that it has come once, however often it has.
    OnlyOneTimeIsCounted => [
        "carrick-guest-linux bells::many::a_late_ring_beside_a_read" says "by 12",
        "carrick-ladder timerfds::one_that_nobody_reads_rings_once" says "how it ended"];
    /// Somebody sets it as a read is on its way out, and that read says what has come of both settings.
    OneReadAddsTwoSettings => ["carrick-guest-linux bells::many::a_read_beside_the_next_setting" says "one read has two settings"];
    /// A reader gets its CPU long after the clock has let it go. What has come in between is in no read.
    WhatComesAfterTheGrantIsLost => ["carrick-ladder timerfds::a_late_clock_loses_no_time" says "how it ended, reads: true"];
    /// `timerfd_gettime` goes by whoever was there last, and not by the clock.
    WhatIsLeftIsOld => ["carrick-ladder timerfds::a_late_clock_loses_no_time" says "how it ended, reads: false"];
    /// A `poll` finds a timer only once its clock has rung, however late it is.
    ALookWaitsForTheRing => [
        "carrick-guest-linux bells::many::a_poll_before_the_ring" says "a poll waits for the ring",
        "carrick-guest-linux bells::ships::a_poll_before_the_ring" says "a poll waits for the ring"];
    /// Nobody tells the clock when it comes next.
    NobodySetsTheClock => ["carrick-ladder timerfds::one_that_nobody_reads_rings_once" says "how often it rings"];
    /// Its clock rings, and whoever sleeps there hears of it only once somebody else looks. Whoever comes later sees by itself how late it is.
    ARingTellsNobody => [
        "carrick-guest-linux bells::many::a_ring_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux bells::ships::a_ring_beside_a_reader" says "a thread sleeps for ever",
        "carrick-guest-linux bells::many::a_ring_beside_a_poll" says "a thread sleeps for ever",
        "carrick-guest-linux bells::ships::a_ring_beside_a_poll" says "a thread sleeps for ever"];
    /// A read leaves it to the next one to tell the clock. Somebody else went to sleep while that read was on its way out, and no clock rings for them.
    TheNextReadSetsTheClock => [
        "carrick-guest-linux bells::many::a_reader_sleeps_beside_a_read" says "a thread sleeps for ever",
        "carrick-guest-linux bells::ships::a_reader_sleeps_beside_a_read" says "a thread sleeps for ever"];
    /// Somebody sets it to a time that is over, and a `poll` that sleeps there hears of it only once somebody else looks.
    ATimeThatIsOverWakesNobody => [
        "carrick-guest-linux bells::many::a_poll_beside_a_time_that_is_over" says "a thread sleeps for ever",
        "carrick-guest-linux bells::ships::a_poll_beside_a_time_that_is_over" says "a thread sleeps for ever"];
    /// A reader is killed just as it comes, and throws that time away. So nobody else can read it.
    AKilledReaderTakesATimeAlong => [
        "carrick-guest-linux bells::many::a_reader_is_killed_beside_a_ring" says "one reader has it",
        "carrick-guest-linux bells::ships::a_reader_is_killed_beside_a_ring" says "one reader has it"];
    /// One that comes only once has been read, and is still there for the next one.
    OnceIsReadAgain => [
        "carrick-guest-linux bells::many::two_readers_of_one_time" says "how often it has come",
        "carrick-guest-linux bells::ships::two_readers_of_one_time" says "how often it has come"];
    /// A clock rings for a time that a program has changed meanwhile, and that counts for the new one.
    AnOldBellRings => ["carrick-guest-linux bells::many::a_ring_beside_a_later_time" says "it rang for a time that was gone"];
    /// Its last descriptor has gone, and it goes on waiting for its time. Until then nobody can use its memory again.
    ABellOutlivesItsFile => [
        "carrick-guest-linux bells::many::a_late_ring_beside_a_read" says "O4: a gate went away while something waited for it",
        "carrick-ladder timerfds::a_timer_goes_with_its_file" says "what is left"];
    /// Somebody sleeps until one comes. The check of an idle machine hears that something waits, and nobody says what.
    NobodyShowsABell => ["carrick-ladder timerfds::whoever_waits_for_a_timer_goes_on" says "objects wait that nobody shows",
        "carrick-ladder s3_ends_as_on_linux" says "objects wait that nobody shows"];
}
