//! What can go wrong in `write_file.rs`, and who notices.
carrick_wire::mistakes! {
    /// A write leaves the open file's position where it was, so the next one goes over it.
    AWriteStaysWhereItWas => ["carrick-guest-linux write_file::tests::one_write_goes_behind_the_other" says "the place behind it"];
    /// A file opened with `O_APPEND` is written where the position is. Two who keep one log write over each other.
    AnAppendGoesToItsPlace => [
        "carrick-guest-linux write_file::tests::an_append_goes_to_the_end" says "behind the other one's",
        "carrick-ladder f6_ends_as_on_linux" says "so much is missing at the end"];
    /// Whoever writes looks where the position is, and lets go of it until its bytes are in. Another program that has the same open file writes there too.
    TwoWriteAtOnePlace => ["carrick-guest-linux write_file::tests::two_programs_write_at_one_position" says "how long it is"];
    /// `pwrite` moves the position, and the next `write` goes on from there.
    PwriteMovesThePosition => ["carrick-guest-linux write_file::tests::a_write_at_a_place_moves_nothing" says "the place stays"];
    /// Nobody asks `RLIMIT_FSIZE`.
    NoFileIsTooLong => ["carrick-guest-linux write_file::tests::a_limit_holds_for_a_files_length" says "what has room"];
    /// Whoever goes behind that limit only hears EFBIG. Without SIGXFSZ, a program that looks at no answer writes on for ever.
    NobodyHearsOfAFileTooLong => ["carrick-guest-linux write_file::tests::a_limit_holds_for_a_files_length" says "which signals wait"];
    /// A descriptor that only reads can make the file shorter.
    WhoeverReadsMayCut => ["carrick-guest-linux write_file::tests::whoever_only_reads_cuts_nothing" says "ftruncate"];
    /// `truncate` with a path doesn't ask whether somebody runs the file. So a program loses its bytes while it runs.
    ATruncateAsksNobody => ["carrick-guest-linux write_file::tests::a_program_that_runs_keeps_its_bytes" says "truncate, and it runs"];
}
