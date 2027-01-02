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
    /// The first process that ends closes the files of another one that has the same table.
    TheFirstUserClosesTheFiles => ["carrick-guest-linux table_ends::ships::the_last_two_go_beside_another_process" says "a file is closed, and somebody uses the table"];
    /// A thread is refused, and its count on the table goes only with its objects. So nobody closes the files when its process ends.
    ARefusedOneStaysCounted => ["carrick-guest-linux table_ends::ships::a_new_one_beside_a_kill" says "a process has ended, and its files are open"];
    /// A new program has the table of another process, and what goes with `execve` is closed for that one too.
    AnExecveKeepsTheCommonTable => ["carrick-guest-linux table_ends::ships::an_execve_beside_the_other_ones_end" says "an execve has closed a file for another process"];
    /// A program has its table alone, and its `execve` makes a copy all the same. That takes time and memory for nothing.
    AnExecveCopiesForNobody => ["carrick-guest-linux table_ends::ships::an_execve_beside_the_other_ones_end" says "a copy, and nobody else has the table"];
    /// A new program has a copy, and still counts where it came from. So nobody is the last there.
    AnExecveStaysCounted => ["carrick-guest-linux table_ends::ships::an_execve_beside_the_other_ones_end" says "a process has ended, and its files are open"];
    /// A thread is the last one at a table, and others of its process have gone over to one of their own. It closes nothing, because its process goes on.
    OnlyAProcessCloses => ["carrick-guest-linux table_ends::ships::a_close_range_beside_the_other_ones_end" says "a process has ended, and its files are open"];
    /// A new thread is there, and only then it counts. It may have gone by then, as the only user that anybody knew of.
    ANewOneIsCountedLate => ["carrick-guest-linux table_ends::ships::a_new_one_goes_at_once" says "a file is closed, and somebody uses the table"];
    /// A process has ended and closed its files, and keeps the table until somebody has waited for it.
    AnEndKeepsItsTable => ["carrick-guest-linux table_ends::ships::the_last_two_go" says "a process that has ended keeps its table"];
}
