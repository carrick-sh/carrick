//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A block gets the version that its page has after the fetch, not before it (bug 1 of #4397).
    LateVersion => ["carrick-soft-arm64 first_run" says "it called code that was gone"] only_on "aarch64-linux";
    /// `IC IVAU` raises no version.
    CodeChangeTellsNobody => ["carrick-soft-arm64 rewrite" says "it called code that was gone"] only_on "aarch64-linux";
    /// The host writes new code, and the CPU runs the old one.
    HostWritesTellNobody => ["carrick-soft-arm64 adapter::a_freshly_loaded_kernel_runs" says "an old kernel ran"] only_on "aarch64-linux";
    /// Whoever asks the machine what its counter says hears of the host's. So its wall clock is as late as the host has been running before.
    ItsCounterIsTheHosts => ["carrick-soft-arm64 adapter::a_counter_begins_with_its_machine" says "the wall clock said"] only_on "aarch64-linux";
    /// Translated code reads the host's counter as it is, and the handler takes off what that said when the machine began.
    TranslatedCodeReadsTheHostsClock => [
        "carrick-soft-arm64 translate::inline_pair_tests::a_read_of_the_clock_takes_off_what_was_before" says "what it reads"] only_on "x86_64";
    /// The counters of all other CPUs begin with the host's.
    OnlyTheFirstSoftCpuBegins => ["carrick-soft-arm64 adapter::two_cpus_never_see_time_go_back" says "time went back"] only_on "aarch64-linux";
    /// An interrupt reaches its CPU, and doesn't wake it.
    WakeWakesNobody => ["carrick-soft-arm64 adapter::an_interrupt_wakes_a_sleeping_cpu" says "an interrupt was lost"] only_on "aarch64-linux";
    /// An atomic instruction looks for its page among those that may be read.
    AtomicsNeedOnlyRead => ["carrick-soft-arm64 a_page_that_may_only_be_read" says "an atomic wrote to it"] only_on "aarch64-linux";
    /// The same for a pair of exclusives.
    WindowsNeedOnlyRead => ["carrick-soft-arm64 a_page_that_may_only_be_read" says "an exclusive wrote to it"] only_on "aarch64-linux";
    /// `TLBI` is only for the CPU that runs it.
    FlushTellsNobody => ["carrick-soft-arm64 unmap" says "it read a page that was gone"] only_on "aarch64-linux";
    /// A CPU that has missed more flushes than anybody remembers takes the last ones for all of them.
    OldFlushesAreForgotten => ["carrick-soft-arm64 a_cpu_that_was_away_hears_of_each_flush" says "it read a page that was gone"] only_on "aarch64-linux";
    /// A flush of an address space leaves the links between its own blocks at EL1.
    SpacesOwnNoCode => ["carrick-soft-arm64 a_space_flush_is_for_its_own_code" says "it called a page that was gone"] only_on "aarch64-linux";
    /// A flush of one page takes only that page's own entry, though the CPU has others of the same large page.
    ForgetsLargePages => ["carrick-soft-arm64 physical_tlb::tests::narrow_evict_va_handles_global_large_pages_and_low56_tbi_while_preserving_other_pages" says "a piece of a large page is still there"] only_on "x86_64";
    /// The CPU remembers which pages of 2 MiB it has pieces of, and not which of 1 GiB.
    ForgetsHugePages => ["carrick-soft-arm64 physical_tlb::tests::a_flush_of_one_large_page_remembers_the_other" says "it forgot a large page of 1 << 30"] only_on "x86_64";
    /// A flush that finds one large page forgets that the CPU has others.
    OneFlushForgetsTheOthers => ["carrick-soft-arm64 physical_tlb::tests::a_flush_of_one_large_page_remembers_the_other" says "it forgot a large page"] only_on "x86_64";
    /// A flush of an address space leaves the links between a program's blocks.
    ProgramsKeepTheirLinks => ["carrick-soft-arm64 a_space_flush_is_for_a_programs_code" says "it called a page that was gone"] only_on "aarch64-linux";
    /// A flush of an address space leaves the CPU's translations of its pages.
    SpaceFlushLeavesPages => [
        "carrick-soft-arm64 a_space_flush_is_for_a_programs_code" says "it called a page that was gone",
        "carrick-soft-arm64 a_space_flush_is_for_a_programs_data" says "it used a page that was gone"] only_on "aarch64-linux";
    /// A flush of one page names a space, and that a global page is in all of them is forgotten.
    PageFlushIsForOneSpace => ["carrick-soft-arm64 a_global_page_goes_from_every_space" says "it called a page that was gone"] only_on "aarch64-linux";
    /// Code on a large page counts as code on one small page of it.
    LargeCodeIsSmall => ["carrick-soft-arm64 dispatch::tests::narrow_tlbi_vae1_invalidates_1gib_l1_block_code_leaf_from_distant_subpage" says "must drop links"] only_on "x86_64";
    /// A block runs with another `SCTLR` than it was made for.
    BlocksForAnySctlr => ["carrick-soft-arm64 a_block_is_for_its_sctlr" says "an odd load went through"] only_on "aarch64-linux";
    /// Translated code gets an image's pages to write to, as if they were RAM.
    CodeWritesIntoImages => ["carrick-soft-arm64 memory::tests::nobody_writes_into_an_image" says "code may write to page 0 of an image"] only_on "x86_64";
    /// Before a block, V30 and V31 come from somewhere else than their own place in the frame, as they once did (#5486).
    TheLastVectorsComeFromElsewhere => ["carrick-soft-arm64 translate::inline_pair_tests::each_vector_register_has_its_own_place" says "before a block: a vector register is somewhere else"] only_on "x86_64";
    /// The code before a block uses X1 once more after it has loaded the guest's.
    TheVectorsKeepTheGuestsX1 => ["carrick-soft-arm64 translate::inline_pair_tests::the_guests_x1_comes_last_and_goes_first" says "the block begins with something else in X1"] only_on "x86_64";
    /// Behind a block, V30 and V31 go somewhere else.
    TheLastVectorsGoElsewhere => ["carrick-soft-arm64 every_vector_register_gets_there_and_back" says "these vector registers were lost"] only_on "aarch64-linux";
    /// A CPU that gives up in the middle of its blocks counts as running for ever.
    PanicStaysInside => ["carrick-soft-arm64 memory::tests::whoever_gives_up_holds_up_nobody" says "it still waits for a CPU that is gone"] only_on "x86_64";
    /// A CPU that waits for another one keeps its core until the host takes it away.
    SpinsForEver => ["carrick-soft-arm64 whoever_waits_gives_its_core_away" says "it gave its core away"] only_on "aarch64-linux";
    /// A flush of an address space leaves the pages that its translated code reads by itself.
    SpaceFlushLeavesLoans => ["carrick-soft-arm64 a_space_flush_is_for_a_programs_data" says "it used a page that was gone"] only_on "aarch64-linux";
    /// `TLBI` doesn't wait until the other CPUs have left their blocks.
    FlushWaitsForNobody => ["carrick-soft-arm64 unmap" says "it read a page that was gone"] only_on "aarch64-linux";
    /// An exclusive pair is a compare-and-swap of the value, so a store of the same value goes unnoticed.
    ExclusivesCompareValues => ["carrick-soft-arm64 held" says "it stored after somebody else had"] only_on "aarch64-linux";
    /// A window that the engine can't copy runs while the others do too.
    WindowStopsNobody => [
        "carrick-soft-arm64 long_ldxr" says "an add was lost",
        "carrick-soft-arm64 store_vs_long" says "a store was lost"] only_on "aarch64-linux";
    /// A store that runs in Rust happens once more some microseconds later.
    SlowStoreTwice => ["carrick-soft-arm64 turns_simd" says "a second store wiped out the answer"] only_on "aarch64-linux";
    /// The CPUs run one after the other, a block at a time.
    CpusTakeTurns => ["carrick-soft-arm64 sb_plain" says "it has to go wrong, and never did"] only_on "aarch64-linux";
    /// Translated code runs an `ISB` and doesn't look whether there is new code.
    IsbSeesNoNewCode => ["carrick-soft-arm64 rewrite_behind_isb" says "it called code that was gone"] only_on "aarch64-linux";
    /// `DMB` does nothing.
    BarrierDropped => ["carrick-soft-arm64 sb_dmb" says "both missed the other's store"] only_on "aarch64-linux";
    /// A block runs with tables of links of another size than its code has.
    BlocksForAnyTable => ["carrick-soft-arm64 dispatch::tests::a_block_runs_only_with_tables_of_its_size" says "a block for other tables ran"] only_on "x86_64";
    /// A translated load or store doesn't look whether the stack pointer is a multiple of 16.
    OddStackIsFast => ["carrick-soft-arm64 faults_are_those_of_a_real_cpu" says "another fault than on the host's CPU"] only_on "aarch64-linux";
    /// A loop in one block looks for itself in the table each time.
    LoopsLookForThemselves => ["carrick-soft-arm64 translate::inline_pair_tests::a_loop_in_one_block_goes_straight_back" says "it looked for itself"] only_on "x86_64";
    /// The same for an exclusive window, which has a check of its own.
    OddStackWindowIsFast => ["carrick-soft-arm64 faults_are_those_of_a_real_cpu" says "another fault than on the host's CPU"] only_on "aarch64-linux";
    /// A block goes, and a link to it still holds its memory.
    LinksKeepBlocks => ["carrick-soft-arm64 translated_code_stays_within_its_budget" says "NoRoom"] only_on "aarch64-linux";
    /// The same, for the address spaces that aren't running.
    LinksKeepBlocksElsewhere => ["carrick-soft-arm64 a_block_goes_from_every_address_space" says "links hold what has gone"] only_on "aarch64-linux";
    /// Each page has one place among the CPU's translations, and two pages throw each other out.
    PagesHaveOnePlace => ["carrick-soft-arm64 pages_with_the_same_places_stay" says "it walked the tables for them"] only_on "aarch64-linux";
    /// A flush of one page looks at the first of its places.
    PageFlushLeavesOtherPlaces => [
        "carrick-soft-arm64 a_flush_reaches_every_place" says "a flush of a page left some",
        "carrick-soft-arm64 another_cpus_flush_reaches_every_place" says "a flush of a page left some"] only_on "aarch64-linux";
    /// The same for a flush of an address space.
    SpaceFlushLeavesOtherPlaces => [
        "carrick-soft-arm64 a_flush_reaches_every_place" says "a flush of a space left some",
        "carrick-soft-arm64 another_cpus_flush_reaches_every_place" says "a flush of a space left some"] only_on "aarch64-linux";
    /// And for a flush of everything.
    FullFlushLeavesOtherPlaces => [
        "carrick-soft-arm64 a_flush_reaches_every_place" says "a flush of everything left some",
        "carrick-soft-arm64 another_cpus_flush_reaches_every_place" says "a flush of everything left some"] only_on "aarch64-linux";
    /// A program may read each of the kernel's registers that we have.
    ProgramsReadTheKernels => ["carrick-bare every_instruction_ends_in_the_kernel" says "is the kernel's, and a program could use it"] only_on "aarch64-linux";
    KickIsForgotten => ["carrick-soft-arm64 kick_before_entry" says "it ran a block after a kick"] only_on "aarch64-linux";
    /// `CASP` stores whatever it finds.
    PairsAreNotCompared => [
        "carrick-soft-arm64 a_pair_is_stored_only_if_both_halves_are_as_expected" says "it stored a pair that it may not"]
        only_on "aarch64-linux";
    /// The engine takes the second register of a `CASP` pair for an address of its own.
    PairsAreOneRegister => [
        "carrick-soft-arm64 translate::inline_pair_tests::a_pair_that_is_swapped_keeps_its_registers" says "it lost a register of a pair"]
        only_on "aarch64-linux";
    /// A `CASP` that finds its page missing goes the slow way, which gives back every page that translated code has.
    PairsGetNoPage => ["carrick-soft-arm64 a_swapped_pair_stays_in_translated_code" says "it left translated code"] only_on "aarch64-linux";
    /// The engine takes a step of AES or SHA for no instruction at all, though a program is told that the CPU has them.
    CiphersAreUnknown => [
        "carrick-soft-arm64 a_step_of_a_cipher_is_copied" says "aese v1.16b, v2.16b",
        "carrick-ladder arm64_cpu::what_a_program_is_told_of_works" says "how: Faulted, code: 4"] only_on "aarch64-linux";
    /// A page counts as lent, though translated code won't find it. So the instruction never comes to its end.
    LentInVain => [
        "carrick-soft-arm64 atomics_finish_without_the_mmu" says "it never finished"] only_on "aarch64-linux";
    /// After a store-exclusive without its load, translated code gets no page to write at all.
    StrayStoresTakeThePages => [
        "carrick-soft-arm64 an_exclusive_that_is_left_over_stops_no_atomic" says "a stray store and CASP: it left translated code"]
        only_on "aarch64-linux";
    /// A load-exclusive that nobody stores behind stays open when its window is over.
    LoadsStayOpen => [
        "carrick-soft-arm64 an_exclusive_that_is_left_over_stops_no_atomic" says "a load elsewhere and CASP: it left translated code"]
        only_on "aarch64-linux";
    /// The kernel doesn't hear which ID register a program wanted to read.
    NobodyAsksTheKernel => [
        "carrick-soft-arm64 a_program_that_reads_an_id_register_asks_the_kernel" says "mrs x3, ID_AA64ISAR0_EL1"]
        only_on "aarch64-linux";
    /// Flat translation (`AT` and ordinary MMU-off accesses) allows 48-bit addresses although `ID_AA64MMFR0_EL1.PARange` is 40 bits (#5052).
    AtFlatAllows48Bits => [
        "carrick-soft-arm64 el1_at_enforces_40_bit_pa_range_with_mmu_off_and_on"
        says "AT with MMU off allowed an address above 40 bits",
        "carrick-soft-arm64 mmu_off_loads_stores_and_fetches_above_40_bits_fault_address_size"
        says "MMU-off load at 0x10000000000 (el0=false) must fault"] only_on "x86_64";
    /// Stage-1 walks let `TCR_EL1.IPS` exceed the 40-bit `ID_AA64MMFR0_EL1.PARange` (#5052).
    WalkAllowsIpsAbovePaRange => [
        "carrick-soft-arm64 el1_at_enforces_40_bit_pa_range_with_mmu_off_and_on"
        says "stage-1 walk allowed an output address above the 40-bit PARange",
        "carrick-soft-arm64 stage1_walk::tests::address_size_faults_for_ttbr_table_and_output_above_ips"
        says "stage-1 walk allowed an output address above the 40-bit PARange"] only_on "x86_64";
    /// A panic while running leaves the CPU whole, so it runs again when asked (#4902).
    PanicLeavesCpuWhole => [
        "carrick-soft-arm64 dispatch::tests::a_cpu_that_panicked_never_runs_again"
        says "it ran again after a panic",
        "carrick-soft-arm64 cpu::tests::a_cpu_that_panicked_never_runs_again"
        says "it ran again after a panic",
        "carrick-soft-arm64 a_soft_cpu_that_panicked_in_bell_never_runs_again"
        says "it ran again after a panic"] only_on "aarch64-linux";
    /// A number that is too large for its instruction loses its upper bits, and nobody hears of it (#5486, #5501).
    NumbersAreCutOff => [
        "carrick-soft-arm64 translate::inline_pair_tests::a_number_out_of_reach_is_refused"
        says "these were cut off: ["] only_on "x86_64";
}
