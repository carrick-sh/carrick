//! What can go wrong in this crate, and who notices. It builds everywhere, unlike the rest, so that the
//! runner can read it.
carrick_wire::mistakes! {
    /// `stack_at` forgets that the CPUs' own stacks come first, so it isn't where `map_stack` put the
    /// stack (#4433).
    StackAtIsShifted => ["carrick-bare concurrent_map_stack_loses_no_table"
        says "`stack_at` isn't where `map_stack` put it"] only_on "aarch64";
    /// `finish_flush` skips `dsb ish; isb` after broadcast invalidations, so a reader copies a stale
    /// word before the invalidation completes (#4457).
    FlushSkipsBarrier => ["carrick-bare flush_waits_for_readers"
        says "saw stale word"] only_on "aarch64";
}
