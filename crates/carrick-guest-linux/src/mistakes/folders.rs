//! What can go wrong in `folders.rs`, and who notices.
carrick_wire::mistakes! {
    /// `ls` of a large folder never ends, because each call gives the first names again.
    AListForgetsWhereItWas => ["carrick-guest-linux folders::tests::a_list_with_each_size_of_buffer" says "it goes on and on"];
    /// `ls` misses the first name that doesn't fit into its buffer any more, each time.
    WhatHasNoRoomIsLost => ["carrick-guest-linux folders::tests::a_list_with_each_size_of_buffer" says "with room for 280"];
    /// Two processes that share a descriptor get the same names.
    TwoGetTheSameNames => ["carrick-guest-linux folders::tests::two_processes_list_one_folder" says "each name once"];
    /// `ls` of a large folder shows only the last names that it got at once, and garbage behind them.
    OnlyTheLastStretchCounts => ["carrick-guest-linux folders::tests::a_long_list_is_one_answer" says "in one answer"];
    /// `ls` of a large folder shows the last names that it got at once, and garbage behind them.
    EachStretchIsWrittenOverTheLast => ["carrick-guest-linux folders::tests::a_long_list_is_one_answer"
        says "an entry is as long as its name needs"];
    /// Somebody seeks while a program lists a large folder, and one answer has a name twice.
    AListGoesOnElsewhere => ["carrick-guest-linux folders::tests::a_seek_in_the_middle_ends_a_list" says "a name twice in one answer"];
    /// The same, but only if the seek comes while others have their turn, and not during a copy.
    ASeekInThePauseIsMissed => ["carrick-guest-linux folders::tests::a_seek_in_the_pause_ends_a_list" says "a name twice in one answer"];
    /// However many names a folder has, all of them are copied before anybody else gets a turn or a kill is heard.
    AListNeverBreathes => ["carrick-guest-linux folders::tests::a_long_list_is_killed" says "it goes on and on"];
    /// It breathes, and hears that its process has ended, but not a signal that its thread has to take first, such as SIGQUIT.
    ALongListIsDeafToSignals => ["carrick-guest-linux folders::tests::a_signal_ends_a_long_list" says "it goes on and on"];
}
