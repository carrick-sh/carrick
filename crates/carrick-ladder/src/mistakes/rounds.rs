//! What can go wrong in `rounds`, and who notices.
carrick_wire::mistakes! {
    /// A hundred rounds have one fault too many. That is 4.01 in each and not 4, and somebody calls it 4.
    ACountIsRounded => ["carrick-ladder rounds::tests::one_more_in_a_hundred_rounds_shows" says "is as good as"];
    /// A time slice has ended in the middle of a run, and then any number is right.
    ACutExcusesEverything => ["carrick-ladder rounds::tests::a_cut_explains_so_much_and_no_more" says "cuts can't do",
        "carrick-ladder rounds::tests::a_cut_that_changes_nothing_explains_nothing" says "14 cuts can't do"];
    /// In a shell's fork each round has one fault too many. Ten cuts allow as many, and nobody asks where the entries are that go with them.
    AFaultAloneIsFine => ["carrick-ladder rounds::tests::a_fault_alone_is_no_cut" says "faults and entries, more by"];
    /// A program was cut, and one fault more is counted than there was. The bounds allow it, and only the entries tell.
    ACutCostsAFaultAlone => ["carrick-ladder clocks::a_cut_in_a_fork_with_three_pages" says "faults and entries, more by this"];
    /// A right that didn't come back is excused, though no space has stayed. So a copy too many passes.
    ASpaceStaysUncounted => ["carrick-ladder rounds::tests::only_a_counted_space_excuses_a_copy" says "no space has stayed"];
    /// A time slice has ended in the middle of a run, and that is as good as a right that came back. So a flush that is lost passes.
    ACutIsARight => ["carrick-ladder rounds::tests::only_a_right_stands_for_a_flush" says "a flush is lost"];
    /// A time slice has ended in the middle of a run. That costs a switch more, and somebody calls it a mistake.
    ACutIsNoExcuse => ["carrick-ladder rounds::tests::a_cut_explains_so_much_and_no_more" says "cuts may do",
        "carrick-ladder clocks::a_cut_in_a_threads_life" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_there_and_back" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_beside_sleepers" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_after_a_first_child" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_fork" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_fork_with_three_pages" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_start" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_pipe" says "with 1 cuts at"];
}
