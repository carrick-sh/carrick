//! What can go wrong in `linux.rs`, and who notices.
carrick_wire::mistakes! {
    /// Half of a program's 16 random bytes are always zero.
    HalfOfThemAreZero => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "in every program"];
}
