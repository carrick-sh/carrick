//! What can go wrong in `change.rs`, and who notices.
carrick_wire::mistakes! {
    /// `fchmod` takes a descriptor of `O_PATH`, which stands only for a place.
    APlaceIsAnOpenFile => ["carrick-guest-linux change::tests::a_place_isnt_an_open_file" says "fchmod of a place"];
    /// Somebody changes the rights of a file in a tree that they may only read, and doesn't hear that it's for that.
    AReadOnlyFileGetsNewRights => ["carrick-guest-linux change::tests::nothing_changes_where_one_may_only_read" says "chmod"];
    /// `chown user:group` changes only the user.
    AChownForgetsTheGroup => ["carrick-guest-linux change::tests::an_owner_goes_with_what_he_may" says "the rights, the user and the group"];
    /// `touch` sets a file's times, and the time of its last change stays. A backup that goes by that one misses the file.
    ATimeMovesAlone => ["carrick-guest-linux change::tests::a_program_sets_the_times" says "when it was changed"];
    /// `O_TRUNC` of an empty file leaves its times alone, and `make` takes it for an old one.
    AnEmptyFileStaysAsOld => ["carrick-guest-linux change::tests::a_program_sets_the_times" says "O_TRUNC writes"];
}
