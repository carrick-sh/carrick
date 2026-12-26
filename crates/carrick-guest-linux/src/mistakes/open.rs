//! What can go wrong in `open.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program can open a folder to write into it.
    AFolderCanBeWritten => ["carrick-guest-linux open::tests::open_says_what_linux_said" says "folder, set 0b00000000, access 1"];
    /// A program that asks how a file is open doesn't hear that each `write` goes to the disk.
    OpenForgetsItsFlags => ["carrick-guest-linux open::tests::an_open_file_knows_its_flags" says "as it was opened"];
    /// `open` says that no number is free before it has read the path. Linux 7.0 does so, and 6.12 doesn't. Carrick does as 6.12 for
    /// now, and says in `uname` that it is one.
    ANumberComesFirst => [
        "carrick-guest-linux open::tests::the_first_mistake_wins" says "text, number",
        "carrick-ladder programs_from_the_manuals" says "openat: not as on Linux"];
    /// A failed `open` keeps the descriptor number that it reserved instead of giving it back.
    AnOpenKeepsItsNumber => ["carrick-guest-linux open::tests::a_failed_open_leaves_no_number_behind"
        says "leaves its number free"];
}
