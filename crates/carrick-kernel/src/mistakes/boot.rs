//! What can go wrong in `boot.rs`, and who notices.
carrick_wire::mistakes! {
    /// There is no memory for a thread, and the stack that was for it is lost.
    LaunchLosesItsStack => [
        "carrick-ladder a_launch_without_memory"
            says "STACK: the threads don't have the stacks that are out",
        "carrick-ladder a_fork_without_memory_leaves_nothing" says "a spare stack is still there"];
    /// `Stop` has ended every program, and a new one still starts.
    StartsBesideTheStop => ["carrick-ladder a_stop_beside_a_launch"
        says "LEAVE: the machine is over, and a program isn't"];
    /// A CPU doesn't look whether there is memory where the kernel wants to begin. The loader sees to that too, so only
    /// a boot record that somebody has changed shows it.
    NobodyLooksForRoom => ["carrick-ladder a_kernel_without_room" says "too little memory, and"];
    /// The second personality of a kernel file is kept by the first one's name. So nobody finds it.
    TheSecondKindHasTheFirstName => ["carrick-ladder each_name_in_the_note_is_a_personality"
        says "the kernel file names it, and the kernel has no such personality"];
    /// The kernel starts, and its panic handler doesn't know the boot record. So nobody reads why it has stopped.
    NobodyKeepsTheRecord => ["carrick-kernel kernel_file::tests::a_record_is_there_once_somebody_has_said_so"
        says "it isn't there"];
    /// `sysinfo(2)` `procs` counts only processes instead of live user threads.
    OnlyProcessesCount => ["carrick-ladder sysinfo_counts_threads_not_processes"
        says "sysinfo.procs must count live user threads"];
    /// Nobody goes round the things where somebody hasn't been looked at. Whoever comes behind the first 64 there sleeps for ever, and so does
    /// whoever waits for the second change in a drain.
    NobodyHasTheRests => ["carrick-ladder epolls::a_byte_reaches_all_who_wait_for_a_set"
        says "a thread sleeps that should have gone on",
        "carrick-ladder kernel_operations::a_read_of_nothing_waits_for_a_byte" says "a thread sleeps that should have gone on"];
    /// `sysinfo` counts the kernel's own second thread as one of a program.
    ItsOwnThreadIsAPrograms => ["carrick-ladder sysinfo_counts_threads_not_processes"
        says "sysinfo.procs must count live user threads"];
    /// A program that asks how many threads there are hears of a hidden one too.
    TheHiddenOneIsCounted => ["carrick-ladder nobody_counts_a_hidden_thread" says "so many threads have programs"];
}
