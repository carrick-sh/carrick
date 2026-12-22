//! What can go wrong in this crate, and who notices. It builds everywhere, unlike the rest, so that the
//! runner can read it.
carrick_wire::mistakes! {
    /// A system call doesn't switch interrupts off on its way in, so one can come while the stack
    /// pointer is still the program's (#4431).
    SyscallLeavesInterruptsOn => ["carrick-bare user_registers_survive_a_trap"] only_on "x86_64";
}
