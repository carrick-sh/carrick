//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A block goes on with a page that has changed since it began (bug 1 of #4397).
    BlockMixesVersions => ["carrick-soft-x86 first_run"
        says "it ran an instruction that was gone before the page was finished"] only_on "x86_64";
    /// The engine locks an instruction only if it has the prefix. `XCHG` doesn't need one (bug 4).
    XchgIsntLocked => ["carrick-soft-x86 xchg_split" says "nobody got the lock, or two did"] only_on "x86_64";
    /// It asks whether any code has changed, and only then walks to the block's page (bug 7).
    CounterBeforeTheWalk => ["carrick-soft-x86 code_remap" says "it ran a page that had moved"] only_on "x86_64";
    /// `INVLPG` does nothing.
    NoFlush => [
        "carrick-soft-x86 pte_flip" says "it ran the page that was there before the flush",
        "carrick-soft-x86 unmap" says "it reached a page that was gone"] only_on "x86_64";
    KickWaitsForABlock => ["carrick-soft-x86 kick_before_entry" says "it ran a block after a kick"] only_on "x86_64";
    /// The host gets a locked access across two cache lines. Some hosts take a hundred times as long for it.
    HostLocksTwoLines => ["carrick-soft-x86 a_lock_across_two_lines_isnt_the_hosts" says "across two"] only_on "x86_64";
    /// A locked access across two lines or two pages works on a copy, and stops nobody meanwhile.
    CopyIsntLocked => [
        "carrick-soft-x86 lock_cross_line" says "an update across two lines was lost",
        "carrick-soft-x86 split_vs_split" says "an update across two pages was lost"] only_on "x86_64";
    /// The engine takes a break in a long `REPE SCAS`. If it faults after that, the flags are those of the last comparison.
    BreakShowsInTheFlags => ["carrick-soft-x86 a_fault_in_the_middle_of_a_comparison_keeps_the_flags"
        says "the flags after 4096 rounds"] only_on "x86_64";
    /// The flags go back to what they were not only at a fault, but at the comparison's end too.
    EndLosesTheFlags => ["carrick-soft-x86 a_fault_in_the_middle_of_a_comparison_keeps_the_flags"
        says "the program's end after 1 rounds"] only_on "x86_64";
    /// `LOCK INC` loses its lock when it is written anew.
    LockPrefixDropped => ["carrick-soft-x86 lock_line" says "a locked add was lost"] only_on "x86_64";
    /// A panic in a helper goes on into translated code, which nobody can unwind.
    PanicsGoThrough => [
        "carrick-soft-x86 a_panic_while_it_looks_for_memory" says "the process ended with its CPU",
        "carrick-soft-x86 a_panic_while_it_stores_a_copy" says "the process ended with its CPU",
        "carrick-soft-x86 a_panic_in_an_instruction_of_our_own" says "the process ended with its CPU"] only_on "x86_64";
    /// Whoever stores into a page of code says so, and others wait for the end. If the store panics, nobody says that it's over.
    PanicLeavesTheMark => [
        "carrick-soft-x86 a_panic_in_a_store_into_code" says "another CPU doesn't get on",
        "carrick-soft-x86 a_panic_between_two_blocks" says "another CPU doesn't get on"] only_on "x86_64";
    /// A CPU that is broken still counts as in. Whoever has to be alone waits for it.
    BrokenCpuStaysIn => [
        "carrick-soft-x86 a_panic_while_it_looks_for_memory" says "another CPU doesn't get on",
        "carrick-soft-x86 a_panic_between_blocks_leaves_no_other_cpu_waiting" says "another CPU doesn't get on"] only_on "x86_64";
    /// Its session tells the clock how many blocks have run. If the clock is what panicked, it does so again.
    BrokenCpuAsksTheTime => ["carrick-soft-x86 a_panic_while_it_looks_for_memory"
        says "it asked the time again"] only_on "x86_64";
    /// The helper that stores a copy panics, and its block goes on with the next instruction.
    BlockGoesOnAfterACopy => ["carrick-soft-x86 a_panic_while_it_stores_a_copy" says "the block went on"] only_on "x86_64";
    /// `MOVSXD` to 16 bits reads four bytes. Only two of them have been checked.
    MovsxdReadsFour => ["carrick-soft-x86 movsxd_to_16_bits_reads_two_bytes"
        says "it doesn't read two bytes"] only_on "x86_64";
    /// An x87 store that raises a page fault has already emptied the registers.
    PopsBeforeItFaults => ["carrick-soft-x86 an_x87_number_goes_nowhere_or_all_the_way"
        says "are not as on"] only_on "x86_64";
    /// A new block gets its exits only after others have gone to make room. So it may get those of the block that has just run,
    /// and the link that this one waits for leads the new block to itself.
    ExitsComeAfterTheRoom => ["carrick-soft-x86 a_block_may_go_while_the_next_one_comes" says "it went another way"] only_on "x86_64";
    /// An address that is none is `#GP`, on the stack too (#4665).
    NoStackFault => ["carrick-soft-x86 an_address_that_is_none_is_the_stacks_fault_or_not"
        says "aren't the fault that they are"] only_on "x86_64";
    /// An SS prefix makes it the stack's fault, whatever the address begins with.
    PrefixMakesItTheStack => ["carrick-soft-x86 an_address_that_is_none_is_the_stacks_fault_or_not"
        says "aren't the fault that they are"] only_on "x86_64";
    /// RBP makes it the stack's fault as an index too.
    IndexMakesItTheStack => ["carrick-soft-x86 an_address_that_is_none_is_the_stacks_fault_or_not"
        says "aren't the fault that they are"] only_on "x86_64";
    /// `ENTER` reads its callers' frames through RBP as if they were data.
    EnterReadsData => ["carrick-soft-x86 an_address_that_is_none_is_the_stacks_fault_or_not"
        says "aren't the fault that they are"] only_on "x86_64";
    /// With RBP it's the stack's fault, although FS or GS is added.
    StackInSpiteOfFs => ["carrick-soft-x86 an_address_that_is_none_is_the_stacks_fault_or_not"
        says "aren't the fault that they are"] only_on "x86_64";
    /// The table of links has only as many places as there may be blocks. A new block is there before an old one goes, so the one
    /// that comes when all places are taken gets none, and is never linked.
    NoPlaceForTheNewBlock => ["carrick-soft-x86 a_block_is_linked_when_all_places_are_taken"
        says "nothing leads to block 4096"] only_on "x86_64";
    /// `POPF` and `POPFQ` at CPL > 0 leave `NT` alone instead of loading it from the stack (#5052).
    PopfForgetsNt => ["carrick-soft-x86 popf_and_popfq_at_cpl3_match_the_real_cpu"
        says "flags after POPF/POPFQ at CPL 3 don't match the real CPU"] only_on "x86_64";
    /// `PUSHFQ` strips `VIF` and `VIP` along with `RF` and `VM` (#5052).
    PushfDropsVifVip => ["carrick-soft-x86 pushfq_keeps_vif_and_vip_and_clears_rf_and_vm"
        says "dropped VIF or VIP"] only_on "x86_64";
    /// Old SSE instructions run when `CR4.OSFXSR` is 0 instead of raising `#UD` (#5052).
    OldSseRunsWithoutOsfxsr => ["carrick-soft-x86 old_sse_instructions_raise_ud_without_osfxsr"
        says "old SSE instruction ran while CR4.OSFXSR was 0"] only_on "x86_64";
    /// Multi-instruction blocks are not split when `CR4.OSFXSR` is 0, so mid-block SSE runs (#5052).
    MidBlockSseRunsWithoutOsfxsr => ["carrick-soft-x86 mid_block_sse_faults_without_osfxsr_and_chains_when_enabled"
        says "mid-block old SSE ran after CR4.OSFXSR was cleared"] only_on "x86_64";
    /// Legacy `LDMXCSR` and `STMXCSR` ignore `CR4.OSFXSR == 0` (#5052).
    MxcsrIgnoresOsfxsr => ["carrick-soft-x86 old_sse_instructions_raise_ud_without_osfxsr"
        says "LDMXCSR/STMXCSR ran while CR4.OSFXSR was 0"] only_on "x86_64";
    /// A panic between two blocks leaves the CPU whole, so it runs again when asked (#4902).
    PanicBetweenBlocksLeavesCpuWhole => ["carrick-soft-x86 a_panic_between_blocks_breaks_the_cpu"
        says "it ran again after a panic between blocks"] only_on "x86_64";
    /// The hardware page-table walk gives up after 64 CAS retries instead of continuing (#5103).
    WalkCapsCasRetries => ["carrick-soft-x86 hardware_accessed_and_dirty_bits_updated_via_cas"
        says "walk gave up after repeated CAS races"] only_on "x86_64";
    /// Each AVX instruction form leaks host memory instead of releasing it with its block (#5103).
    AvxFormsKeepMemory => ["carrick-soft-x86 many_forms_of_an_instruction_keep_no_memory"
        says "MiB more than before"] only_on "x86_64";
    /// A row has seen all that it needs, and goes on for all of its rounds. On a busy machine it runs out of its time then (#5127).
    ARowGoesOnForNothing => ["carrick-soft-x86 a_row_that_has_seen_enough_is_over" says "goes on for nothing"] only_on "x86_64";
}
