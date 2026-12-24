//! What can go wrong in `memory.rs`, and who notices.
carrick_wire::mistakes! {
    /// A program maps something at 0, so its null pointers point to something.
    ANullPointerIsAPlace => ["carrick-ladder every_listed_program_ran" says "maps: "];
}
