//! What can go wrong in this crate, and who notices.
crate::mistakes! {
    /// `push` says whether to ring before it has published the slot.
    PushDecidesFirst => ["carrick-wire model::a_push_beside_the_last_look"];
    /// The slot's number is published before it is in its place.
    TailRelaxed => ["carrick-wire model::a_request_is_whole", "carrick-bare a_slot_arrives_whole"] only_on "aarch64";
}
