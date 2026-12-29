//! What can go wrong in `time.rs`, and who notices.
carrick_wire::mistakes! {
    /// The CPUs' clocks are an hour apart. A program goes on at another CPU, and time goes back for it.
    EachCpuHasItsOwnTime => ["carrick-ladder a_clock_never_goes_back" says "how the parent ended"];
    /// The kernel doesn't look at what the host has said of the wall clock. So the guest lives in 1970.
    WallIsForgotten => [
        "carrick-ladder each_clock_shows_its_time" says "how the parent ended",
        "carrick-ladder the_wall_clock_is_the_hosts" says "the host's wall clock says"];
    /// A clock that goes on in steps shows its next one. A program looks at a fine clock behind it, and that says it's earlier.
    ACoarseClockIsAhead => [
        "carrick-ladder a_coarse_clock_stands_still_between_two_steps" says "a tick behind a step: how the parent ended",
        "carrick-ladder programs_from_the_manuals" says "clocks: not as on Linux"];
    /// Something comes again and again, and somebody is late for it once. From then on all the others are late as well.
    ALateBeatIsANewOne => ["carrick-guest-linux timers::many::a_late_handler_keeps_the_beat" says "it has lost its beat"];
    /// The kernel takes the counter for twice as fast as it is. All its clocks still agree.
    EveryClockIsSlow => [
        "carrick-ladder each_clock_shows_its_time" says "how the parent ended",
        "carrick-ladder the_wall_clock_is_the_hosts" says "carrick's clock went on by"];
    /// Wall-clock sleepers ignore the setting number, so moving the wall clock ahead wakes nobody.
    WallNumberIgnored => [
        "carrick-kernel model::wall::ships::a_setting_beside_going_to_sleep" says "a thread sleeps for ever"];
    /// The wall-clock walk stops after the first chunk of 32 sleepers.
    WallWalkStopsAtOneChunk => [
        "carrick-kernel model::wall::a_walk_wakes_more_than_one_chunk" says "all 40 sleepers wake"];
    /// `WallWaiters::is_over` returns false at rest, so every idle hold walks the whole wall-clock queue.
    WallWaitersNeverOver => [
        "carrick-kernel time::tests::a_thousand_sleepers_are_not_walked_at_rest"
            says "idle hold walked the wall-clock queue"];
    /// `WallWaiters::arm_wait` ignores a refusal from `enrol_if_current`, so a late waiter misses a clock setting.
    WallRefusalIgnored => [
        "carrick-kernel model::wall::many::arming_beside_two_settings"
            says "missed a setting",
        "carrick-kernel model::wall::ships::arming_beside_two_settings"
            says "missed a setting"];
    /// The page has the old time of the wall, and the number of the new setting. So nobody ever mends it.
    SettingAndVersionAreReadApart => [
        "carrick-kernel model::clock_page::ships::the_wall_is_set_between_two_doors"
            says "the page shows the wall's time by an old setting"];
    /// A program has read the page, which another CPU has written, and sleeps from an earlier moment on.
    ASleepBeginsAtItsOwnCounter => [
        "carrick-kernel model::clock_page::ships::a_call_beside_a_door"
            says "a sleep begins before what the page has shown"];
    /// The program has read a moment in the page, and its CPU's counter is behind. It asks whether that moment has come, and hears no.
    AMomentInThePageHasntCome => [
        "carrick-ladder clock::what_the_page_shows_has_come"
            says "the page shows it, and a call says not yet"];
    AWallTimeInThePageHasntCome => [
        "carrick-ladder clock::what_the_page_shows_has_come"
            says "the page shows the wall's time, and a call says not yet"];
    /// A program asks whether a time has come, and hears yes. It never slept for it.
    NobodyNotesWhoAsks => [
        "carrick-ladder clock::a_time_that_has_come_is_in_the_page"
            says "the page is older than what a call has said"];
    /// Whoever only looks whether something is there, without a wait, has the page written each time.
    NoTimeAtAllIsAMoment => [
        "carrick-ladder clock::a_sleep_of_no_time_writes_nothing"
            says "the page is written for a sleep of no time"];
}
