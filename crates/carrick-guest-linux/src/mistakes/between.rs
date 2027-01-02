//! What can go wrong in `between.rs`, and who notices.
carrick_wire::mistakes! {
    /// A call leaves the positions of its files where they were. The next one moves the same bytes again.
    AMoveLeavesThePosition => ["carrick-guest-linux between::tests::a_copy_goes_on_where_the_last_one_ended" says "the first position"];
    /// A program gives a place of its own, and never hears where the next call begins.
    TheProgramsPlaceStays => ["carrick-guest-linux between::tests::a_place_of_its_own_leaves_the_position" says "both places"];
    /// `copy_file_range` copies a range of a file over itself, and reads what it has just written.
    ACopyRunsIntoItself => ["carrick-guest-linux between::tests::what_a_copy_refuses" says "over itself"];
    /// `copy_file_range` copies from the image into another tree, where Linux leaves that to the program.
    ACopyLeavesItsTree => ["carrick-guest-linux between::tests::what_a_copy_refuses" says "from another tree"];
    /// A file that is open only to append gets bytes at its position.
    AMoveGoesIntoALog => [
        "carrick-guest-linux between::tests::what_a_copy_refuses" says "into a log",
        "carrick-guest-linux between::tests::bytes_go_through_a_pipe" says "into a log"];
    /// `tee` of no bytes looks at nothing, and not even at a flag that nobody knows.
    ATeeOfNothingIsAlwaysFine => ["carrick-guest-linux between::tests::bytes_go_from_pipe_to_pipe" says "a flag that nobody knows"];
    /// Somebody opens a pipe with a name to read and to write, and only the first counts.
    APipeWithANameHasOneEnd => ["carrick-guest-linux between::tests::a_pipe_with_a_name_has_both_ends" says "two go in"];
    /// `SPLICE_F_NONBLOCK` says nothing, and the call sleeps at an empty pipe.
    ASpliceWaitsAnyway => ["carrick-guest-linux between::tests::nobody_has_to_wait" says "it waits, after [3, 0]"];
}
