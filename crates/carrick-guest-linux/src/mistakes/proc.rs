//! What can go wrong in `/proc`, and who notices.
carrick_wire::mistakes! {
    /// A program's name containing `)` or a space is truncated at the first bracket or space in
    /// `/proc/.../stat`, breaking parsing of the remaining fields.
    TheNameEndsTheField => [
        "carrick-guest-linux proc::tests::stat_formats_name_with_bracket_and_space" says "comm with bracket and space",
        "carrick-ladder programs_from_the_manuals" says "proc_stat: not as on Linux"];
    /// `/proc/.../stat` reads `FamilyL` and `SignalsL` in two separate holds instead of one,
    /// allowing a concurrent process/thread exit to produce an inconsistent snapshot.
    ProcLooksInTwoHolds => [
        "carrick-guest-linux family::tests::proc_stat_is_one_hold" says "one hold"];
    /// `/proc/<pid>/task` skips the boundary thread ID when advancing to the next bounded portion.
    TaskListSkipsOnPortion => [
        "carrick-guest-linux family::tests::proc_task_list_spans_portions" says "all threads",
        "carrick-guest-linux family::tests::proc_task_list_beside_changing_threads" says "steady thread"];
}
