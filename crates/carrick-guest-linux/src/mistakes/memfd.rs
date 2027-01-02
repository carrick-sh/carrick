//! What can go wrong in `memfd.rs`, and who notices.
carrick_wire::mistakes! {
    /// A name of any length is taken, where Linux says EINVAL.
    AMemfdsNameIsAsLongAsItLikes => ["carrick-guest-linux memfd::tests::a_file_that_no_path_leads_to" says "a name of 250 bytes"];
}
