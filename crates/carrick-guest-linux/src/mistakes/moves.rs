//! What can go wrong in `moves.rs`, and who notices.
carrick_wire::mistakes! {
    /// A file takes the place of an empty folder, and a folder that of a file. Whoever had a file there has lost it.
    AnythingFitsOntoAnything => ["carrick-guest-linux moves::tests::only_what_fits_is_replaced" says "a file onto a folder"];
    /// A file gets a name that only a folder can have, and a script that wanted to move into a folder has lost the one that was there.
    ASlashMeansNothingToAMove => ["carrick-guest-linux moves::tests::only_what_fits_is_replaced" says "a file and a slash"];
    /// Two names of one file are as good as two files. So the first name goes, and a program that wanted to keep both has one.
    TwoNamesAreTwoFiles => ["carrick-guest-linux moves::tests::two_names_of_one_file_stay" says "the first is there"];
    /// A folder on which something is mounted gets another name, and nobody finds the mount any more.
    AMountsNameMoves => ["carrick-guest-linux moves::tests::a_mount_moves_only_with_the_folder_above" says "a rename where something is mounted"];
    /// `RENAME_NOREPLACE` replaces what is there all the same.
    NeverOverAnythingIsForgotten => ["carrick-ladder cases_that_run_already_f_m" says "moves_names: not as on Linux"];
    /// A program writes the new version of a file beside it and gives it the file's name, as editors do. It hears that the name is taken.
    NothingIsEverReplaced => ["carrick-ladder f4_ends_as_on_linux" says "a rename says -17"];
    /// A file gets another name, and the time of its last change stays. A program that copies what has changed since yesterday leaves it out.
    WhatMovesKeepsItsTime => ["carrick-ladder cases_that_run_already_n_r" says "names_together: not as on Linux"];
    /// Whoever moves something onto a folder far above it looks at all the folders between before anybody else gets a turn.
    TheWayUpIsOneStretch => ["carrick-guest-linux moves::tests::a_long_way_up_gives_way" says "how often it may give way"];
}
