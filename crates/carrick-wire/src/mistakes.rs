//! What can go wrong in this crate, and who notices.
crate::mistakes! {
    /// The host reads a request and doesn't care what else is in its slot.
    SpareWordPasses => ["carrick-wire every_malformed_slot_is_refused" says "a spare word passes"];
    /// A request may name more than the host does in one go.
    AnyLengthPasses => ["carrick-wire every_malformed_slot_is_refused" says "in piece 12 passes"];
    /// The other side claims to have sent more than there are slots, and is believed.
    TailTooFarPasses => ["carrick-wire a_ring_that_makes_no_sense_is_refused" says "waiting after"];
    /// The other side sends a slot that isn't there.
    NoSuchSlotPasses => ["carrick-wire a_ring_that_makes_no_sense_is_refused" says "there is no slot"];
    /// The host answers with an error that the kernel doesn't know, and it counts as none.
    UnknownErrorPasses => ["carrick-wire a_reply_says_how_much_and_why" says "is known"];
    /// An aligned word is copied out byte by byte, so half of it can be new and half old.
    WordsInPieces => ["carrick-wire an_aligned_word_never_arrives_in_pieces" says "a word in pieces"];
}
