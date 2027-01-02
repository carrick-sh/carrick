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
    /// `copy_file_range` copies no range of a file to another place in that file, as if each two met.
    ACopyInOneFileIsRefused => ["carrick-guest-linux between::tests::what_a_copy_refuses" says "within one file"];
    /// `O_NONBLOCK` of the pipe itself says nothing to `splice`, and the call sleeps.
    APipesOwnMarkSaysNothing => ["carrick-guest-linux between::tests::a_pipe_says_itself_that_nobody_waits" says "it waits, after [0, 5]"];
    /// `copy_file_range` asks for more than has room, and two ranges meet that wouldn't.
    ACopyIsAsLongAsItAsks => ["carrick-guest-linux between::tests::a_limit_holds_for_what_comes" says "in one file, and what has room is in front"];
    /// `copy_file_range` of no bytes, to where no file may be: it's 0, and nobody hears of the limit.
    ACopyOfNothingIsNeverTooLong => ["carrick-guest-linux between::tests::a_limit_holds_for_what_comes" says "no bytes behind it"];
    /// `sendfile` and `splice` bring as much as has room, and nobody hears that there was more.
    NobodyHearsOfTheRest => ["carrick-guest-linux between::tests::a_limit_holds_for_what_comes" says "the signal for the rest"];
    /// The null device gives zeros to `sendfile` and `splice`, and never ends.
    TheNullDeviceGivesZeros => ["carrick-guest-linux between::tests::devices_give_and_take" says "null gives nothing"];
    /// The full device takes a pipe's bytes, and they are gone.
    TheFullDeviceSwallows => ["carrick-guest-linux between::tests::devices_give_and_take" says "full takes nothing"];
    /// `sendfile` and `splice` from the random device: behind the first 512 bytes of each page the same ones come again. A program may take them for a key.
    OnlyTheFirstPieceIsRandom => ["carrick-ladder cases_that_run_already_a_e" says "devices_between: not as on Linux"];
    /// `splice` takes bytes for a place in a device behind which they don't all fit, and they are gone.
    NoLengthIsTooMuchForADevice => ["carrick-ladder cases_that_run_already_a_e" says "devices_between: not as on Linux"];
    /// A program gives a place for a device, and hears another one.
    ADeviceHasPlaces => ["carrick-guest-linux between::tests::devices_give_and_take" says "the place"];
    /// `sendfile` refuses a folder as a source also if it's to send nothing.
    NothingIsRefused => ["carrick-guest-linux between::tests::devices_give_and_take" says "nothing of a folder"];
}
