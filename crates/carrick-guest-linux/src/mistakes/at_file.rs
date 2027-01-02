//! What can go wrong in `at_file.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever comes later puts a note of their own in the place of the one that is there. So one of them writes to the file, and the other one runs it.
    ASecondNoteTakesThePlace => ["carrick-guest-linux at_files::ships::one_writes_and_one_runs" says "a file is written and runs"];
    /// Two open a new pipe with a name at once, and each puts a pipe of their own there. So each waits at its own.
    ASecondPipeTakesThePlace => ["carrick-guest-linux fifos::ships::two_open_at_once" says "a thread sleeps for ever"];
    /// Two lock a file at once that nobody has locked yet, and each puts locks of their own there. So both are alone with it.
    SecondLocksTakeThePlace => ["carrick-guest-linux file_locks::ships::two_lock_it_first" says "one is alone, but 2 are"];
    /// A look reads the number and then stores it. Whoever has given one back in between is still counted, and nobody runs the file again.
    ALookStoresWhatItHasRead => ["carrick-guest-linux at_files::ships::one_writer_goes_beside_another" says "NOTE:"];
    /// A file was open to write, and never runs again.
    AWriterCountsForEver => ["carrick-guest-linux at_file::tests::who_has_it_open_to_write" says "NOTE: a file goes, and somebody still uses it"];
    /// An `execve` has come to nothing, and the file counts as running. So nobody writes to it again.
    AProgramRunsForEver => ["carrick-guest-linux at_file::tests::who_has_it_open_to_write" says "NOTE: a file goes, and somebody still uses it"];
}
