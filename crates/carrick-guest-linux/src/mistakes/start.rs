//! What can go wrong in `start.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program asks `prctl` for something that nobody has written, and nobody hears of that.
    AnotherOperationIsNoGap => [
        "carrick-guest-linux calls::another_operation_of_prctl_is_counted" says "gaps in carrick",
        "carrick-ladder cases_that_run_already" says "prctl: not as on Linux"];
    /// A thread gives itself a short name, and what is behind that has to be there too. If it's a hole, that is EFAULT.
    ANameGoesOnBehindItsZero => ["carrick-guest-linux calls::a_name_ends_at_its_zero" says "left"];
    /// `arch_prctl` says that a thread pointer into the kernel's half is set, and it isn't.
    ABadPointerIsForgotten => [
        "carrick-ladder a_program_sets_its_thread_pointers" says "carrick's answers to",
        "carrick-ladder no_thread_pointer_is_behind_the_user_half" says "carrick's answers to"]
        only_on "x86_64";
    /// A long `getrandom` gives the same bytes again and again.
    EveryPieceIsTheSame => [
        "carrick-ladder on_carrick::a_buffer_full_of_random_bytes" says "the same 16 bytes twice",
        "carrick-ladder programs_from_the_manuals" says "getrandom: not as on Linux"];
    /// `getrandom` runs into a hole and says EFAULT, although the program has got the bytes before it.
    AHoleLosesTheCount => [
        "carrick-ladder random_bytes_stop_at_a_hole" says "carrick's answers to",
        "carrick-ladder programs_from_the_manuals" says "getrandom: not as on Linux"];
    /// A long `getrandom` keeps its CPU to the end. So others wait, and it hears of a kill only then.
    RandomNeverBreathes => ["carrick-ladder a_kill_ends_a_long_getrandom" says "it went on to the end"];
}
