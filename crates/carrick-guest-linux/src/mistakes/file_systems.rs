//! What can go wrong in `file_systems.rs`, and who notices.
carrick_wire::mistakes! {
    /// `statfs` says of an image that it's on no device, and `stat` names one.
    AnImageIsOnAnotherDevice => ["carrick-guest-linux file_systems::tests::statfs_agrees_with_stat" says "the device of /"];
    /// `statfs` says that an image has no files.
    AnImageHasNoFiles => ["carrick-guest-linux file_systems::tests::statfs_agrees_with_stat" says "how many files there are"];
    /// Nobody asks what the mount of a file has been called, and `/proc` is an image like the root.
    EachMountIsAnImage => ["carrick-guest-linux file_systems::tests::each_mount_says_what_it_is" says "how large the folder /proc is"];
    /// `statfs` stops at a link that leads to nothing, and speaks of the file system that the link is on.
    StatfsStopsAtALink => ["carrick-ladder cases_that_run_already_n_z" says "statfs-links: not as on Linux"];
    /// `fstatfs` says of the null device that it's a pipe.
    TheNullDeviceIsAPipe => ["carrick-ladder programs_from_the_manuals" says "statfs: not as on Linux"];
}
