//! What can go wrong in `folders.rs`, and who notices.
carrick_wire::mistakes! {
    /// `ls` of a large folder never ends, because each call gives the first names again.
    AListForgetsWhereItWas => ["carrick-guest-linux folders::tests::a_list_with_each_size_of_buffer" says "it goes on and on"];
    /// A program with a small buffer hears of an entry that isn't whole.
    AListSplitsARecord => ["carrick-guest-linux folders::tests::a_list_with_each_size_of_buffer" says "room for"];
    /// Two processes that share a descriptor get the same names.
    TwoGetTheSameNames => ["carrick-guest-linux folders::tests::two_processes_list_one_folder" says "each name once"];
    /// However many names a folder has, all of them are copied before anybody else gets a turn or a kill is heard.
    AListNeverBreathes => ["carrick-guest-linux folders::tests::a_long_list_is_killed" says "it goes on and on"];
}
