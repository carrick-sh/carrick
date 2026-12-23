//! What can go wrong in this crate, and who notices.
crate::mistakes! {
    /// The host reads a request and doesn't care what else is in its slot.
    SpareWordPasses => ["carrick-wire every_malformed_slot_is_refused" says "a spare word passes"];
    /// An aligned word is copied out byte by byte, so half of it can be new and half old.
    WordsInPieces => ["carrick-wire an_aligned_word_never_arrives_in_pieces" says "a word in pieces"];
}
