//! What can go wrong in `lines`, and who notices.
carrick_wire::mistakes! {
    /// The file that slice 4 sorts has a line fewer than it says, and nobody compares it with anything.
    ALineIsForgotten => ["carrick-ladder lines::tests::they_are_always_the_same" says "how many lines there are"];
}
