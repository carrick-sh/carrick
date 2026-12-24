//! What can go wrong in `regs.rs`, and who notices.
carrick_wire::mistakes! {
    /// The CPU takes each segment base for the other one. A program that reads back what it set doesn't see that.
    FsAndGsAreSwapped => ["carrick-ladder a_program_sets_its_thread_pointers"
        says "the first wrong one is"] only_on "x86_64";
    /// The kernel knows what an arm64 program asks its CPU, and ends it as if Linux had no answer: with SIGILL.
    NoIdRegisterAnswers => ["carrick-ladder arm64_cpu::linux_answers_for_the_cpu"
        says "how: Faulted, code: 4"] only_on "aarch64-linux";
}
