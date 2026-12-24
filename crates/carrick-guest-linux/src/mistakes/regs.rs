//! What can go wrong in `regs.rs`, and who notices.
carrick_wire::mistakes! {
    /// The CPU takes each segment base for the other one. A program that reads back what it set doesn't see that.
    FsAndGsAreSwapped => ["carrick-ladder a_program_sets_its_thread_pointers"
        says "the first wrong one is"] only_on "x86_64";
}
