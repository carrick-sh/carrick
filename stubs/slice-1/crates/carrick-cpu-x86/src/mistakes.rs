//! What can go wrong in this crate, and who notices. Compiled everywhere, even where the rest is empty.
carrick_wire::mistakes! {
    /// A system call doesn't switch interrupts off on its way in (#4431).
    SyscallLeavesInterruptsOn => ["carrick-bare user_registers_survive_a_trap"] only_on "x86_64";
}
