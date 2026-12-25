//! What can go wrong in `time.rs`, and who notices.
carrick_wire::mistakes! {
    /// The CPUs' clocks are an hour apart. A program goes on at another CPU, and time goes back for it.
    EachCpuHasItsOwnTime => ["carrick-ladder a_clock_never_goes_back" says "how the parent ended"];
    /// The kernel doesn't look at what the host has said of the wall clock. So the guest lives in 1970.
    WallIsForgotten => [
        "carrick-ladder each_clock_shows_its_time" says "how the parent ended",
        "carrick-ladder the_wall_clock_is_the_hosts" says "the host's wall clock says"];
    /// The kernel takes the counter for twice as fast as it is. All its clocks still agree.
    EveryClockIsSlow => [
        "carrick-ladder each_clock_shows_its_time" says "how the parent ended",
        "carrick-ladder the_wall_clock_is_the_hosts" says "carrick's clock went on by"];
}
