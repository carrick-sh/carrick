//! What can go wrong in `proc.rs`, and who notices.
carrick_wire::mistakes! {
    /// With many mounts nobody can read the list of them, and `df` shows nothing at all.
    AListOfMountsIsShort => ["carrick-guest-linux listed::tests::a_long_list_is_all_there" says "a list of all mounts"];
    /// A process name with `)` or a space is cut short in `/proc/.../stat`.
    TheNameEndsTheField => ["carrick-ladder programs_from_the_manuals" says "proc_stat: not as on Linux"];
    /// Listing `/proc` drops the process that didn't fit into a full `Portion`.
    ProcListLosesTail => ["carrick-guest-linux family::tests::proc_root_list_portions" says "all processes listed through Portion"];
    /// `Proc::above` looks up the current birth of `of` instead of keeping the key's own `of`.
    ProcAboveUsesCurrentBirth => ["carrick-guest-linux family::tests::proc_all_rows_reject_reused_process_and_thread" says "reused process via above"];
    /// Rows under `task/<U>` check `key.of` too, breaking `U`'s folder when `T` exits while `U` lives.
    TaskRowChecksOuterToo => ["carrick-guest-linux family::tests::proc_all_rows_reject_reused_process_and_thread" says "U keeps answering when T exits"];
    /// `getcwd` (`Asks::Named`) on `task/<tid>` uses the lenient `Stands` answer instead of checking `inside`.
    GetcwdUsesStandsOnTaskTid => ["carrick-guest-linux family::tests::proc_all_rows_and_questions_matrix" says "Named on gone pid/task/tid"];
    /// `file_nr` of `/proc/<pid>/task` uses the PID instead of the birth.
    TaskFileNrUsesNumber => ["carrick-guest-linux family::tests::proc_all_rows_reject_reused_process_and_thread" says "reused process task has distinct FileId"];
    /// `file_nr` under `task/<tid>` uses the TID instead of the birth.
    TaskTidFileNrUsesNumber => ["carrick-guest-linux family::tests::proc_all_rows_reject_reused_process_and_thread" says "reused thread task/<tid> has distinct FileId"];
    /// `/proc/.../stat` and `/proc/.../status` report a stopped thread as running/sleeping instead of `T`.
    ProcStoppedShowsAsSleeping => ["carrick-guest-linux family::tests::proc_stat_shows_stopped_only_after_thread_stands" says "stopped thread shows T"];
    /// `/proc/.../stat` and `/proc/.../status` report `S` for each thread that sleeps, also for one that hears no signal.
    ProcEachSleepIsLight => ["carrick-ladder cases_that_run_already_n_z" says "proc_asleep: not as on Linux"];
    /// `/proc/.../stat` and `/proc/.../status` say how a thread sleeps, also if it's stopped.
    ProcAsleepBeforeStopped => ["carrick-ladder cases_that_run_already_n_z" says "proc_asleep: not as on Linux"];
    /// `/proc/.../stat` and `/proc/.../status` report `T` as soon as a halt begins, before the thread has stood.
    ProcToldToStopShowsTAlready => ["carrick-guest-linux family::tests::proc_stat_shows_stopped_only_after_thread_stands" says "alerted thread not yet stopped"];
    /// `/proc/.../status` writes zero for all signal masks (`SigPnd`, `ShdPnd`, `SigBlk`, `SigIgn`, `SigCgt`).
    ProcStatusOmitsSignalMasks => ["carrick-ladder programs_from_the_manuals" says "proc_status: not as on Linux"];
    /// `/proc/.../status` writes `Name:` raw instead of escaping newline (`\n`) and backslash (`\\`).
    ProcStatusRawName => ["carrick-ladder programs_from_the_manuals" says "proc_status: not as on Linux"];
    /// `/proc/.../status` writes zero signal masks for a zombie process or exited leader.
    ProcStatusZombieZeroMasks => ["carrick-ladder programs_from_the_manuals" says "proc_status: not as on Linux"];
    /// `/proc/.../status` swaps `SigPnd` and `ShdPnd`.
    ProcStatusSwapsThreadAndSharedPending => ["carrick-ladder programs_from_the_manuals" says "proc_status: not as on Linux"];
    /// A thread sleeps in `rt_sigtimedwait`, and `SigBlk` still has what it waits for.
    ProcStatusShowsWhatItWaitsFor => ["carrick-ladder cases_that_run_already_n_z" says "proc_status-sigtimedwait: not as on Linux"];
    /// Writing `/proc/<pid>/comm` skips the same-process check and lets another process rename it.
    ProcCommAllowsOtherProcess => ["carrick-ladder programs_from_the_manuals" says "proc_comm: not as on Linux"];
    /// `writev` reads the `iovec` list before rejecting writes to a non-writable `/proc` file, signalfd, epoll set, or pidfd.
    WritevReadsListBeforeProcWriteCheck => [
        "carrick-ladder programs_from_the_manuals" says "proc_stat-writev: not as on Linux",
        "carrick-ladder cases_that_run_already_n_z" says "signalfd4-read: not as on Linux",
        "carrick-ladder timerfds::a_writev_is_refused_before_its_list" says "how the parent ended",
    ];
}
