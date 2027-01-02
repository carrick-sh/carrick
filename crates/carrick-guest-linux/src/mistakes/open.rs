//! What can go wrong in `open.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program has asked for a file that never gets a name, and somebody gives it one.
    AnExclusiveFileGetsAName => ["carrick-guest-linux names::tests::a_file_without_a_name_gets_one" says "it never gets a name"];
    /// Somebody runs a file while the one who made it without a name still writes to it.
    NobodyWritesToANamelessFile => ["carrick-guest-linux names::tests::a_file_without_a_name_gets_one" says "whoever writes to it"];
    /// A program can open a folder to write into it.
    AFolderCanBeWritten => ["carrick-guest-linux open::tests::open_says_what_linux_said" says "folder, set 0b00000000, access 1"];
    /// A program that asks how a file is open doesn't hear that each `write` goes to the disk.
    OpenForgetsItsFlags => ["carrick-guest-linux open::tests::an_open_file_knows_its_flags" says "as it was opened"];
    /// A file that should close when another program begins stays open in that program.
    OpenatForgetsCloexec => ["carrick-guest-linux open::tests::a_descriptor_knows_whether_it_closes" says "it closes"];
    /// `open` says that no number is free before it has read the path. Linux 7.0 does so, and 6.12 doesn't. Carrick does as 6.12 for
    /// now, and says in `uname` that it is one.
    ANumberComesFirst => [
        "carrick-guest-linux open::tests::the_first_mistake_wins" says "text, number",
        "carrick-ladder programs_from_the_manuals" says "openat: not as on Linux"];
    /// A failed `open` keeps the descriptor number that it reserved instead of giving it back.
    AnOpenKeepsItsNumber => ["carrick-guest-linux open::tests::a_failed_open_leaves_no_number_behind"
        says "leaves its number free"];
    /// A process goes into a file, and no name leads anywhere from there.
    AProcessCanBeInAFile => ["carrick-guest-linux open::tests::an_open_folder_is_a_place_to_go" says "a file"];
    /// `find` opens the folder where it begins with `O_PATH`, and wants to go back there. `fchdir` says that nothing is open there.
    APlaceIsNoFolderToGoTo => ["carrick-guest-linux open::tests::an_open_folder_is_a_place_to_go" says "a file's place"];
    /// Opening a `/proc` file generates its text at `open` instead of at the first `read`.
    ATextIsMadeAtOpen => ["carrick-ladder programs_from_the_manuals" says "proc_stat: not as on Linux"];
    /// `fchdir` skips `place.alive`, allowing a process to enter a gone `/proc/<pid>` folder.
    FchdirSkipsAliveCheck => ["carrick-guest-linux read::tests::proc_syscalls_on_fake_cpu" says "fchdir gone /proc/2"];
    /// A device opens with `O_DIRECT`, and Linux says EINVAL.
    ADeviceTakesODirect => ["carrick-guest-linux devices::tests::what_doesnt_open" says "O_DIRECT"];
}
