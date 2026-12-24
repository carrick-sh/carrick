//! What can go wrong in `random.rs`, and who notices.
carrick_wire::mistakes! {
    /// Whoever asks for random bytes leaves the key as it was, so the next one gets the same bytes.
    EverybodyGetsTheSame => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "two are the same"];
    /// Every 64 random bytes of one request are the same.
    EveryBlockIsTheFirst => ["carrick-kernel random::tests::a_long_request_gets_one_block_after_the_other"
        says "of 65 bytes"];
}
