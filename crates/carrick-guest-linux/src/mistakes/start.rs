//! What can go wrong in `start.rs`, and who notices.
carrick_wire::mistakes! {
    /// `arch_prctl` says that a thread pointer into the kernel's half is set, and it isn't.
    ABadPointerIsForgotten => [
        "carrick-ladder a_program_sets_its_thread_pointers" says "carrick's answers to",
        "carrick-ladder no_thread_pointer_is_behind_the_user_half" says "carrick's answers to"]
        only_on "x86_64";
}
