//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The runner is content as long as any CPU goes on, so one that is stuck hides behind the others.
    AnyCpuWillDo => ["carrick-bare host::tests::a_stuck_cpu_cannot_hide_behind_another"
        says "nobody is stuck"];
    /// Some of the instructions that a program runs are for the host to do, because there is no RAM where they write. That
    /// stops the machine.
    AnInstructionLeaves => ["carrick-bare every_instruction_ends_in_the_kernel" says "broken(the guest"];
    /// A program's call reaches the host's bell. The host answers it, and the guest goes on as if nothing had happened.
    AProgramRings => ["carrick-bare every_instruction_ends_in_the_kernel" says "a program rang the host's bell"];
}
