//! What can go wrong in `read.rs`, and who notices.
carrick_wire::mistakes! {
    /// Two processes that share an open file read the same bytes.
    ReadersHaveTheirOwnPosition => ["carrick-guest-linux read::tests::the_child_reads_on" says "the child goes on"];
    /// The same, if one comes while the other one still copies.
    AReaderCopiesFirst => ["carrick-guest-linux read::tests::two_processes_share_a_position"
        says "each byte is read once"];
    /// What didn't fit in the program's memory is gone: its next read begins behind that. So it is if a signal has ended the read.
    AHoleIsPassedOver => [
        "carrick-guest-linux read::tests::a_hole_sets_the_position_back" says "goes on at the hole",
        "carrick-guest-linux read::tests::a_signal_ends_a_long_read" says "begins where it stopped"];
    /// The bytes before a hole count only if it's in the first stretch.
    ALaterHoleTakesItsStretch => ["carrick-guest-linux read::tests::a_hole_behind_the_first_stretch"
        says "what fitted into both stretches"];
    /// A reader that finds a hole undoes what somebody else has asked for since.
    ThePositionGoesBackAnyway => ["carrick-guest-linux read::tests::a_hole_sets_the_position_back"
        says "somebody else has moved it"];
    /// However long a read is, all of it is copied before anybody else gets a turn or a kill is heard.
    ALongReadNeverBreathes => ["carrick-guest-linux read::tests::a_long_read_is_killed" says "it goes on and on"];
    /// It breathes, and hears that its process has ended, but not a signal that its thread has to take first, such as SIGQUIT.
    ALongReadIsDeafToSignals => ["carrick-guest-linux read::tests::a_signal_ends_a_long_read" says "it goes on and on"];
    /// `pread` changes where the next `read` begins.
    PreadMovesThePosition => ["carrick-guest-linux read::tests::a_seek_says_where_it_goes"
        says "pread leaves it"];
    /// `lseek` of a timerfd is ESPIPE, as `pread64` is, and not 0.
    NoPlacesIsAnError => ["carrick-ladder timerfds::each_without_places_has_its_own_answer"
        says "how the parent ended"];
    /// `read` of a folder is EISDIR even where a file would say that it can't be so long.
    AFolderHasNoFarPlaces => ["carrick-guest-linux read::tests::a_read_never_goes_behind_the_last_place"
        says "behind the last place, 0"];
    /// An open file keeps the attributes that `open` saw instead of asking the file again on each call.
    AStatusIsKept => ["carrick-guest-linux read::tests::an_open_file_asks_its_attributes_each_time"
        says "asks the file's attributes each time"];
    /// Seeking back to 0 on a `/proc` file shows the old text instead of regenerating it.
    ASeekBackShowsTheOldText => ["carrick-ladder programs_from_the_manuals" says "proc_walk: not as on Linux"];
    /// A made-up text read advances the position by the requested length instead of bytes copied before a hole.
    TextReadMovesByAsked => ["carrick-guest-linux read::tests::proc_syscalls_on_fake_cpu" says "position advances by 10"];
}
