//! What can go wrong in `usage.rs`, and who notices.
carrick_wire::mistakes! {
    /// A thread asks what it has used, and hears what its whole process has.
    AThreadHearsOfAll => ["carrick-ladder threads::a_thread_hears_what_it_has_used" says "one CPU should be at"];
    /// A bad number for whose usage is wanted, and nowhere to write it. The program hears of the place, and not of the number.
    ABadPlaceComesBeforeWhose => ["carrick-ladder threads::a_thread_hears_what_it_has_used" says "how the parent ended"];
    /// A parent asks what its child has used, as it waits for that. It gets its child, and nobody writes the usage.
    NobodyHearsWhatItUsed => ["carrick-ladder cases_that_run_already_n_z" says "wait4-usage: not as on Linux"];
    /// `times(2)` leaves out the CPU time of reaped children.
    TimesOmitsChildren => ["carrick-guest-linux calls::times_reports_own_and_child_ticks" says "reaped child time"];
    /// `times(2)` leaves out the calling process's own CPU time.
    TimesOmitsOwn => ["carrick-guest-linux calls::times_reports_own_and_child_ticks" says "own time"];
}
