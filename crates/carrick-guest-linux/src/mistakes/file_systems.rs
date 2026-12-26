//! What can go wrong in `file_systems.rs`, and who notices.
carrick_wire::mistakes! {
    /// `statfs` stops at a link that leads to nothing, and speaks of the file system that the link is on.
    StatfsStopsAtALink => ["carrick-ladder cases_that_run_already" says "statfs-links: not as on Linux"];
    /// `fstatfs` says of the null device that it's a pipe.
    TheNullDeviceIsAPipe => ["carrick-ladder programs_from_the_manuals" says "statfs: not as on Linux"];
}
