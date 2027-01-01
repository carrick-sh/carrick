//! What can go wrong in `tests_stumble_script`, and who notices.
carrick_wire::mistakes! {
    /// `scripts/stumble.sh` goes on even when less than 20 GiB of disk space is free.
    AStumbleWithoutRoomGoesOn => ["carrick-ladder low_disk_space_stops_the_run" says "must stop below 20 GiB free"];
}
