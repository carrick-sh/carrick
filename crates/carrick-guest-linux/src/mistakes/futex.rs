//! What can go wrong in `futex.rs`, and who notices.
carrick_wire::mistakes! {
    /// Somebody wakes a number that all may have, and nobody looks whether it's there.
    NobodyLooksForTheNumber => ["carrick-ladder programs_from_the_manuals" says "futex_wake: not as on Linux"];
    /// Somebody wakes a number that only this process has, and it has to be there. The C library then ends a program for nothing.
    ItsOwnNumberIsRead => ["carrick-ladder programs_from_the_manuals" says "futex_wake: not as on Linux"];
    /// Whoever wants to wait hears that somebody has woken it, and goes on without its lock.
    NobodyHasToWait => ["carrick-guest-linux futex::tests::nobody_can_wait_yet" says "FUTEX_WAKE has to look for whoever waits"];
}
