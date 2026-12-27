//! What can go wrong in this crate, and who notices. It builds everywhere, unlike the rest, so that the
//! runner can read it.
carrick_wire::mistakes! {
    /// The host says that it can't bring many pages at once, and the kernel goes on asking.
    ANoIsntHeard => ["carrick-ladder a_host_that_cant_bring_an_image_is_asked_once"
        says "the kernel thinks that the host has brought something"] only_on "x86_64";
    /// A system call doesn't switch interrupts off on its way in, so one can come while the stack
    /// pointer is still the program's (#4431).
    SyscallLeavesInterruptsOn => ["carrick-bare user_registers_survive_a_trap"
        says "kernel flags dirty"] only_on "x86_64";
    /// `stack_at` forgets that the CPUs' own stacks come first, so it isn't where `map_stack` put the
    /// stack (#4433).
    StackAtIsShifted => ["carrick-bare concurrent_map_stack_loses_no_table"
        says "`stack_at` isn't where `map_stack` put it"] only_on "x86_64";
    /// `Flush::wait` returns before other CPUs finish their flush, so a reader with interrupts masked
    /// still sees the page being replaced (#4457).
    FlushReturnsEarly => ["carrick-bare x86_flush_waits_out_masked_section"
        says "Flush::wait returned early while reader had IF=0"] only_on "x86_64";
    /// It waits for the first CPU that it has asked, and forgets the others.
    AFlushWaitsForOne => [
        "carrick-cpu-x86 a_flush_waits_for_every_reader" says "it went on before all had answered",
        "carrick-bare x86_flush_waits_out_masked_section"
            says "Flush::wait returned early while reader had IF=0"
    ] only_on "x86_64";
    /// A thread's stack is mapped as if it stayed for ever. So a CPU that is asked to flush keeps the old one.
    StacksAreGlobal => ["carrick-bare x86_stacks_arent_global"
        says "of a thread's stack is global"] only_on "x86_64";
    /// A flush of the stacks looks for CPUs with a program's space, and those that have none forget nothing.
    NobodyFlushesStacks => ["carrick-cpu-x86 a_flush_of_the_stacks_leaves_nobody_out" says "safety violation"];
    /// A CPU doesn't say that it has the kernel's table, until it leaves its first program's. So a flush of the stacks
    /// leaves it out.
    BootLoadsNoTable => ["carrick-bare x86_every_cpu_starts_with_a_table"
        says "a flush of the stacks would leave this CPU out"] only_on "x86_64";
    /// It waits for the last one that it has asked. Whoever has waited for that one has often waited for all.
    AFlushWaitsForTheLast => ["carrick-cpu-x86 a_flush_waits_for_every_reader"
        says "it went on before all had answered"];
    /// It looks at the first 20 CPUs, and the rows about flushes have no more.
    AFlushAsks20 => ["carrick-cpu-x86 a_flush_waits_for_every_reader" says "it didn't ask every CPU"];
    /// One write reaches 16 CPUs, and there are only two for up to 64.
    AFlushReaches32 => ["carrick-bare x86_a_flush_reaches_every_cpu"
        says "nobody told this CPU to flush"] only_on "x86_64";
    /// A CPU hears another's request to flush, and doesn't do it. KVM hides that from the other: it ends the
    /// wait once it takes the CPU off its core.
    NobodyAnswersAFlush => ["carrick-bare the_fault_path_answers_a_flush"
        says "a CPU heard of a flush, and didn't do it"] only_on "x86_64";
    /// Interrupts stay masked after a program's fault. Then a CPU that waits for a lock on its fault path
    /// doesn't answer a flush.
    TrapLeavesInterruptsOff => ["carrick-bare the_fault_path_answers_a_flush"
        says "interrupts are masked after a fault"] only_on "x86_64";
    /// Nobody fills the CPU's own stacks at boot, so what lies there says nothing about how deep they were
    /// used.
    StackNotFilled => ["carrick-bare a_leafs_own_stacks_are_measured"
        says "nobody has filled this CPU's stacks"] only_on "x86_64";
    /// Programs are shown UMIP, and nobody switches it on. So they can read where the kernel's tables are.
    UmipStaysOff => ["carrick-bare a_program_cant_read_the_tables_places"
        says "a program read what only the kernel may know"] only_on "x86_64";
    /// A frame says that this CPU has every bit of `MXCSR`, and is believed. Then the next frame can have one that `XRSTOR` faults on.
    AProgramSaysWhatTheCpuHas => ["carrick-cpu-x86 regs::tests::set_vectors_masks_mxcsr_and_header" says "it has believed the image"];
    /// The upper half of each AVX register isn't loaded, so a program finds what another one had in there.
    UpperHalvesStay => ["carrick-ladder what_a_new_program_finds"
        says "everything else is as at a start: no"] only_on "x86_64";
    /// The same with DS, which a program can change.
    ASelectorStays => ["carrick-ladder what_a_new_program_finds"
        says "everything else is as at a start: no"] only_on "x86_64";
    /// `load_extra` forgets to load the user GS base, so a program's GS base does not survive a switch.
    GsBaseIsForgotten => ["carrick-bare x86_selectors"
        says "saved segment bases did not survive switch"] only_on "x86_64";
    /// The CPU layer finds a boot record that can't be, and stops without saying what is wrong with it.
    LawBreaksInSilence => ["carrick-ladder a_law_that_breaks_before_the_kernel" says "nobody says why"] only_on "x86_64";
    /// A program's pages are marked as if every program had them. The CPU keeps them when another program runs, and that one
    /// runs the first one's code.
    ///
    /// The CPU may forget such a page at any time. So now and then it's the first one that runs the second one's code.
    AProgramsPagesAreGlobal => ["carrick-ladder different_code_at_one_address" says "one's code",
        "carrick-ladder closing::two_programs_with_other_code_take_turns" says "on 1 CPUs"] only_on "x86_64";
    /// Something is mapped right below a thread's stack: a page that the kernel gives to somebody else. Whoever runs over the end of
    /// the stack writes there, and nobody hears of it before the next page.
    APageIsBelowTheStack => [
        "carrick-ladder a_thread_that_goes_too_deep_stops_at_the_first_page" says "pages that it has written on",
        "carrick-ladder a_frame_that_is_too_large_stops_at_the_first_page" says "and not at the first page"]
        only_on "x86_64";
}
