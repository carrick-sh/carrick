//! What can go wrong in `listed.rs`, and who notices.
carrick_wire::mistakes! {
    /// A path with a blank in it ends at that blank, and whoever goes by the list looks in another folder.
    ABlankEndsAMountsName => ["carrick-guest-linux listed::tests::both_lists_say_what_stat_says" says "the fields of a mount"];
    /// Nobody sees from the list that an image can't be written.
    EveryMountIsReadWrite => ["carrick-guest-linux listed::tests::both_lists_say_what_stat_says" says "how each is mounted"];
}
