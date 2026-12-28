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
    /// `sysinfo(2)` `procs` counts only processes instead of live user threads.
    OnlyProcessesCount => ["carrick-ladder sysinfo_counts_threads_not_processes"
        says "sysinfo.procs must count live user threads"];
}
