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
    /// A reader asks how long the file is and then waits until the position is free. Whoever had it has written more meanwhile, and the reader takes that for the end.
    AReaderAsksTooEarly => ["carrick-guest-linux write_file::tests::whoever_reads_behind_a_writer_finds_its_bytes" says "how much is behind it"];
    /// A reader that finds a hole undoes what somebody else has asked for since.
    ThePositionGoesBackAnyway => ["carrick-guest-linux read::tests::a_hole_sets_the_position_back"
        says "somebody else has moved it"];
    /// The same, if somebody has gone to the very place where the read would have ended: only the place is compared.
    OnlyThePlaceIsCompared => ["carrick-guest-linux read::tests::a_position_that_was_set_twice_to_the_same_place"
        says "a seek that came later is lost"];
    /// Somebody only asks where the position is, or reads nothing. A reader that finds a hole takes that for a new place, and nobody gets the rest.
    WhoeverAsksHasSetIt => [
        "carrick-guest-linux read::tests::whoever_only_asks_sets_no_position" says "nobody has moved it",
        "carrick-guest-linux read::tests::whoever_reads_nothing_sets_no_position" says "nobody has moved it"];
    /// A reader that couldn't copy a byte puts the position back, and that counts like a seek. Somebody who stands before a hole meanwhile leaves the rest to nobody.
    WhoeverGotNothingHasSetIt => ["carrick-guest-linux read::tests::whoever_gets_efault_sets_no_position" says "nobody has moved it"];
    /// However long a read is, all of it is copied before anybody else gets a turn or a kill is heard.
    ALongReadNeverBreathes => ["carrick-guest-linux read::tests::a_long_read_is_killed" says "it goes on and on"];
    /// It breathes, and hears that its process has ended, but not a signal that its thread has to take first, such as SIGQUIT.
    ALongReadIsDeafToSignals => ["carrick-guest-linux read::tests::a_signal_ends_a_long_read" says "it goes on and on"];
    /// `pread` changes where the next `read` begins.
    PreadMovesThePosition => ["carrick-guest-linux read::tests::a_seek_says_where_it_goes"
        says "pread leaves it"];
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
    /// A program reads at the end of a file, and its time of reading stays.
    OnlyBytesAreARead => ["carrick-guest-linux read::tests::what_moves_the_time_of_reading"
        says "a read at the end"];
    /// The same for a read into memory that isn't there.
    AFailedReadIsNone => ["carrick-guest-linux read::tests::what_moves_the_time_of_reading"
        says "a read to nowhere"];
    /// A backup opens all files with `O_NOATIME`, and each says that it was read.
    AQuietReadIsSeen => ["carrick-guest-linux read::tests::what_moves_the_time_of_reading"
        says "a read with O_NOATIME"];
    /// A program is started, and its file says that nobody has read it.
    AStartIsNoRead => ["carrick-guest-linux read::tests::what_moves_the_time_of_reading"
        says "a start"];
    /// Bytes come out of a pipe with a name, and it says that it was never read.
    ANamedPipeIsNeverRead => ["carrick-guest-linux read::tests::what_moves_a_named_pipes_times"
        says "a read"];
    /// Bytes go into a pipe with a name, and it says that it was never written to.
    ANamedPipeIsNeverWritten => ["carrick-guest-linux read::tests::what_moves_a_named_pipes_times"
        says "a write"];
}
