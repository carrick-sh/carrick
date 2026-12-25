//! What can go wrong in `open.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program can open a folder to write into it.
    AFolderCanBeWritten => ["carrick-guest-linux open::tests::open_says_what_linux_said" says "folder, set 0b00000000, access 1"];
    /// A program that asks how a file is open doesn't hear that each `write` goes to the disk.
    OpenForgetsItsFlags => ["carrick-guest-linux open::tests::an_open_file_knows_its_flags" says "as it was opened"];
}
