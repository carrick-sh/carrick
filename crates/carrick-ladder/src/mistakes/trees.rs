//! What can go wrong in `trees`, and who notices.
carrick_wire::mistakes! {
    /// Somebody asks for a tree by its type, and only questions by name are looked for.
    ATypeIsNoQuestion => ["carrick-ladder trees::tests::each_question_is_seen" says "what this asks"];
}
