//! What can go wrong in this crate, and who notices.
crate::mistakes! {
    /// An aligned word is copied out byte by byte, so half of it can be new and half old.
    WordsInPieces => ["carrick-wire an_aligned_word_never_arrives_in_pieces" says "a word in pieces"];
}
