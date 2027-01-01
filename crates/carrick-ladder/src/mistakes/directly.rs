//! What can go wrong in `directly`, and who notices.
carrick_wire::mistakes! {
    /// A case that says something else as process 1 is asked as a child, and compared with what process 1 has said.
    ProcessOneIsNothingSpecial => ["carrick-ladder directly::tests::a_case_has_a_container_if_its_answer_depends_on_one"
        says "it asks about process 1"];
    /// A case that asks what it finds at its start is never asked without an `execve` before it.
    NobodyAsksWithoutAnExecve => ["carrick-ladder directly::tests::who_asks_about_its_start_is_asked_without_an_execve_too"
        says "nobody asks about its start"];
    /// The root of every case can be written, and a program that asks what a root says on which nobody may write hears something else.
    EverybodyMayWriteTheRoot => ["carrick-ladder directly::tests::who_writes_its_root_has_a_container_in_each_form"
        says "hello may not write"];
    /// Somebody ends a run before its program is in the cgroup, and the program doesn't look once it's there.
    NobodyLooksAfterTheMove => ["carrick-ladder without_a_container_a_run_that_was_ended_never_begins"
        says "the program ran" only_on "github"] only_on "x86_64";
    /// `on-linux kill` skips checking whether the process is in the run's cgroup, so a process outside it is killed.
    KillOutsideCgroup => ["carrick-ladder without_a_container_kill_one_refuses_outside_or_gone"
        says "a live process outside the run's cgroup is refused" only_on "github"] only_on "x86_64";
    /// `on-linux kill` accepts a cgroup name like `.` or `..` that could leave the run's cgroup folder.
    AllowBadGroupName => ["carrick-ladder directly::tests::kill_one_refuses_bad_names_and_low_pids"
        says "bad cgroup name must be refused"];
    /// `on-linux kill` accepts process numbers below 2 (0 or 1).
    AllowLowPid => ["carrick-ladder directly::tests::kill_one_refuses_bad_names_and_low_pids"
        says "pid below 2 must be refused"];
    /// `is_in_group` matches a substring of a PID line instead of the whole line.
    MatchPidSubstring => ["carrick-ladder directly::tests::is_in_group_matches_whole_lines_only"
        says "prefix must not match"];
}
