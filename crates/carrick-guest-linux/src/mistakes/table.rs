//! What can go wrong with who uses a table of descriptors, and who notices.
carrick_wire::mistakes! {
    /// The last thread of a process gives its own count back, as all before it have. The process's end finds the table all the same, and takes the count once more.
    ALastThreadClosesItself => ["carrick-guest-linux table_ends::ships::the_last_two_go" says "a thread gives back a table that it doesn't use"];
    /// Of two threads that go at once, each finds the other one still there, because its children haven't been told yet. So nobody leaves the table.
    WhoeverStillHasItsStateIsLeft => ["carrick-guest-linux table_ends::ships::the_last_two_have_children" says "a process ends, and nobody has left its table"];
    /// A thread has to sort another one's children first, and has left its table by then. It does that once more as it asks again.
    ATableIsLeftTwice => ["carrick-guest-linux table_ends::ships::the_last_two_have_children" says "two threads were the last of one process"];
    /// Whoever goes looks how many use the table, and writes that down later. Somebody else has gone in between.
    ATableIsCountedInTwoHolds => ["carrick-guest-linux table_ends::ships::the_last_two_go_beside_another_process" says "a process has ended, and its files are open"];
    /// The last user doesn't close the files, because they go with the table. But somebody may still look at it.
    TheObjectClosesTheFiles => ["carrick-guest-linux table_ends::ships::the_last_two_go" says "a process has ended, and its files are open"];
    /// A child has its table, and then there is no memory for the rest of it. Nobody gives the table back.
    ARefusedChildKeepsItsTable => [
        "carrick-ladder a_fork_without_memory_is_refused" says "are out after a fork has failed",
        "carrick-ladder a_launch_without_memory_is_refused" says "pieces that are out after place"];
    /// The first process that ends closes the files of another one that has the same table.
    TheFirstUserClosesTheFiles => ["carrick-guest-linux table_ends::ships::the_last_two_go_beside_another_process" says "a file is closed, and somebody uses the table"];
    /// A thread is refused, and its count on the table goes only with its objects. So nobody closes the files when its process ends.
    ARefusedOneStaysCounted => ["carrick-guest-linux table_ends::ships::a_new_one_beside_a_kill" says "a process has ended, and its files are open"];
}
