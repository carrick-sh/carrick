//! What can go wrong in `folders.rs`, and who notices.
carrick_wire::mistakes! {
    /// `ls` of a large folder never ends, because each call gives the first names again.
    AListForgetsWhereItWas => ["carrick-guest-linux folders::tests::a_list_with_each_size_of_buffer" says "it goes on and on"];
    /// `ls` misses the first name that doesn't fit into its buffer any more, each time.
    WhatHasNoRoomIsLost => ["carrick-guest-linux folders::tests::a_list_with_each_size_of_buffer" says "with room for 280"];
    /// A list looks where the folder is, copies the names, and moves the place, each in a turn of its own. Two processes that share a
    /// descriptor get the same names, and a seek in the middle of a copy is lost.
    TwoGetTheSameNames => ["carrick-guest-linux folders::tests::two_processes_list_one_folder" says "one CPU should be at",
        "carrick-guest-linux folders::tests::a_seek_in_the_middle_waits_for_the_copy" says "one CPU should be at"];
    /// Somebody waits while another process lists the same folder, and SIGQUIT ends him only after that.
    AFolderIsWaitedForDeafly => ["carrick-guest-linux folders::tests::whoever_waits_for_a_folder_hears_a_signal" says "it hears nothing"];
    /// `ls` of a large folder shows only the last names that it got at once, and garbage behind them.
    OnlyTheLastStretchCounts => ["carrick-guest-linux folders::tests::a_long_list_is_one_answer" says "in one answer"];
    /// `ls` of a large folder shows the last names that it got at once, and garbage behind them.
    EachStretchIsWrittenOverTheLast => ["carrick-guest-linux folders::tests::a_long_list_is_one_answer"
        says "an entry is as long as its name needs"];
    /// Somebody seeks while a program lists a large folder, and one answer has a name twice.
    AListGoesOnElsewhere => ["carrick-guest-linux folders::tests::a_seek_in_the_middle_waits_for_the_copy" says "a name twice in one answer"];
    /// The same, but only if the seek comes while others have their turn, and not during a copy.
    ASeekInThePauseIsMissed => ["carrick-guest-linux folders::tests::a_seek_in_the_pause_ends_a_list" says "a name twice in one answer"];
    /// However many names a folder has, all of them are copied before anybody else gets a turn or a kill is heard.
    AListNeverBreathes => ["carrick-guest-linux folders::tests::a_long_list_is_killed" says "it goes on and on"];
    /// It breathes, and hears that its process has ended, but not a signal that its thread has to take first, such as SIGQUIT.
    ALongListIsDeafToSignals => ["carrick-guest-linux folders::tests::a_signal_ends_a_long_list" says "it goes on and on"];
    /// A wait for the host while holding a folder's position ignores a kill, so whoever waits for the folder hangs too.
    AWaitUnderThePosition => ["carrick-guest-linux folders::tests::a_kill_ends_a_wait_under_the_position"
        says "a kill did not end the wait under the position"];
    /// `mv` of each file that a list shows, to a new name in the same folder, never comes to an end.
    AListShowsWhatIsNew => [
        "carrick-guest-linux folders::tests::what_is_new_comes_in_the_next_list" says "there is no new one",
        "carrick-guest-linux mounting::tests::root::a_list_of_a_root_has_an_end" says "what was there by then"];
    /// A program goes back to the beginning of a folder, or has seen only `.`, and never sees what has come since it first looked.
    ANewBeginningKeepsTheEnd => ["carrick-guest-linux folders::tests::what_is_new_comes_in_the_next_list" says "the new one too",
        "carrick-ladder cases_that_run_already_f_m" says "list_dots: not as on Linux"];
}
