//! What can go wrong in this crate, and who notices. It builds everywhere, unlike the rest, so that the
//! runner can read it.
carrick_wire::mistakes! {
    /// X0 has whatever was there when the kernel rings. This number looks like a call for the hypervisor of a Mac, which
    /// answers it alone. So the machine never starts (#5233). Our own soft CPU doesn't look at X0.
    ABellSaysAnything => ["carrick-ladder the_first_line" says "the kernel wasn't up in"] only_on "aarch64" only_waits 0;
    /// `stack_at` forgets that the CPUs' own stacks come first, so it isn't where `map_stack` put the
    /// stack (#4433).
    StackAtIsShifted => ["carrick-bare concurrent_map_stack_loses_no_table"
        says "`stack_at` isn't where `map_stack` put it"] only_on "aarch64";
    /// `finish_flush` skips `dsb ish; isb` after broadcast invalidations, so a reader copies a stale
    /// word before the invalidation completes (#4457).
    FlushSkipsBarrier => ["carrick-bare flush_waits_for_readers"
        says "saw stale word"] only_on "aarch64";
    /// A program may write to a page again, and no CPU forgets the entry that refuses. A real CPU then never gets on: it doesn't look
    /// at the tables again by itself, so the test ends before it counts the flushes.
    ANewRightTellsNoOther => ["carrick-ladder the_last_one_keeps_the_page"
        says "a fault that never ends"] only_on "aarch64";
    /// A stack is unmapped, and no CPU is told.
    StacksAreNotFlushed => ["carrick-bare a_stack_takes_anothers_place"
        says "it still sees the stack that was there before"] only_on "aarch64";
    /// Interrupts stay masked after a program's fault, so a CPU that waits there hears from nobody.
    TrapLeavesInterruptsOff => ["carrick-bare the_fault_path_answers_a_flush"
        says "interrupts are masked after a fault"] only_on "aarch64";
    /// Nobody fills the CPU's own stacks at boot, so what lies there says nothing about how deep they were
    /// used.
    StackNotFilled => ["carrick-bare a_leafs_own_stacks_are_measured"
        says "nobody has filled this CPU's stacks"] only_on "aarch64";
    /// The CPU layer finds a boot record that can't be, and stops without saying what is wrong with it.
    LawBreaksInSilence => ["carrick-ladder a_law_that_breaks_before_the_kernel" says "nobody says why"] only_on "aarch64";
    /// One wake reaches a group of 16 CPUs, and the one for CPU 16 goes to CPU 0.
    AWakeStaysInTheFirst16 => ["carrick-ladder a_storm_on_more_cpus_than_the_host_has"
        says "it is still waiting for the kernel"] only_on "aarch64";
    /// The kernel clears with an instruction that this CPU doesn't let it use.
    NobodyAsksWhetherItMay => ["carrick-cpu-arm64 zeros::tests::a_block_is_used_only_where_it_may_be"
        says "`DCZID_EL0` is 0b10100"];
    /// It clears one page, and the CPU clears two at once.
    ABlockMayBeTwoPages => ["carrick-cpu-arm64 zeros::tests::a_block_is_used_only_where_it_may_be"
        says "`DCZID_EL0` is 0b1011"];
    /// Whole frames are cleared in steps of two blocks, so every second block keeps what was there.
    ABlockIsTakenForTwo => ["carrick-bare cleared_frames_are_zeros"
        says "isn't zero"] only_on "aarch64";
    /// The last block of the last frame keeps what was there.
    TheLastBlockIsLeftOut => ["carrick-bare cleared_frames_are_zeros"
        says "isn't zero"] only_on "aarch64";
    /// `memmove` begins at the lower end even if it writes to what it still has to read.
    AMoveOnlyGoesUp => ["carrick-bare bytes_go_as_one_by_one"
        says "moved over each other"] only_on "aarch64";
    /// Of a copy that is longer than one turn of the loop, the last 16 bytes don't come.
    ACopyLosesItsEnd => ["carrick-bare bytes_go_as_one_by_one"
        says "copied"] only_on "aarch64";
    /// The same for `memset`.
    AFillLosesItsEnd => ["carrick-bare bytes_go_as_one_by_one"
        says "filled"] only_on "aarch64";
    /// A program's page ends in the middle of a turn. The copy says that nothing of that turn has gone.
    ARefusedTurnIsForgotten => ["carrick-bare copy_stops_at_a_hole"
        says "it's wrong about how many are left"] only_on "aarch64";
    /// A program that writes to an ID register is taken for one that reads it, and goes on.
    AWriteIsARead => ["carrick-cpu-arm64 trap::tests::a_read_of_an_id_register_says_which_and_into_what"
        says "it isn't a read in the space"];
    /// A program that has read an ID register does it again, for ever.
    AReadComesAgain => ["carrick-cpu-arm64 regs::tests::a_read_changes_one_register_and_goes_on" says "into 0"];
    /// A program's pages are marked as if every program had them. The CPU keeps them when another program runs, and that one
    /// runs the first one's code.
    ///
    /// The CPU may forget such a page at any time. So now and then it's the first one that runs the second one's code.
    AProgramsPagesAreGlobal => ["carrick-ladder different_code_at_one_address" says "one's code"] only_on "aarch64";
    /// Something is mapped right below a thread's stack: a page that the kernel gives to somebody else. Whoever runs over the end of
    /// the stack writes there, and nobody hears of it before the next page.
    APageIsBelowTheStack => [
        "carrick-ladder a_thread_that_goes_too_deep_stops_at_the_first_page" says "pages that it has written on",
        "carrick-ladder a_frame_that_is_too_large_stops_at_the_first_page" says "and not at the first page"]
        only_on "aarch64";
}
