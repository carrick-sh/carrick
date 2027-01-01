//! What can go wrong in `fake_cpu_host`, and who notices.
carrick_wire::mistakes! {
    /// The test stops the clock in two steps: it looks at the time, and then it says that the clock stands there. A CPU looks in between,
    /// and hears of an earlier time after that. It waits there until one has.
    TheClockGoesBack => ["carrick-ladder a_clock_that_stops_never_goes_back" says "time went back"];
}
