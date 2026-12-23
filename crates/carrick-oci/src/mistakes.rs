//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A blob has its name while its bytes are still coming. After a kill there is a bad file under a good digest.
    NamedAtOnce => ["carrick-oci kill::a_kill_at_any_step_leaves_a_good_store" says "a bad file under a good digest"];
    /// An image has its name before its layers are here.
    NameFirst => ["carrick-oci kill::a_kill_at_any_step_leaves_a_good_store" says "an image that is there is whole"];
    /// All of a layer is in memory before any of it is on the disk.
    HeldInMemory => ["carrick-oci a_layer_is_never_in_memory" says "bytes to pull a layer of"];
    /// Whatever comes is kept, and nobody asks for its digest.
    AnyDigestWillDo => ["carrick-oci hostile::bytes_with_another_digest_are_refused" says "a bad file under a good digest"];
    /// A blob may be longer than its manifest says, for ever if need be.
    MoreThanItSaid => ["carrick-oci hostile::a_layer_of_another_size_is_refused" says "is damaged"];
    /// A connection that ends too early is no matter, and the digest has to explain it.
    LessThanItSaid => ["carrick-oci hostile::a_layer_of_another_size_is_refused" says "is damaged"];
    /// A pull that fails leaves what it had so far.
    LeavesHalves => ["carrick-oci hostile::bytes_with_another_digest_are_refused" says "a failed pull leaves something"];
    /// Two pulls of the same blob write into the same file.
    TwoWriteOneFile => ["carrick-oci pull::a_pull_in_the_middle_of_another" says "both of them end well"];
    /// Whoever removes `foo:bar` removes `foo/bar:baz` too (#4368).
    OthersGoAlong => ["carrick-oci store::a_removal_takes_nobody_else_along" says "has gone, by ID: false"];
    /// The beginning of an ID removes every image that it fits (#4369).
    EveryImageThatFits => ["carrick-oci store::an_id_that_fits_two_images_removes_none" says "it removed something"];
    /// An ID removes all names that the image has.
    EveryNameOfIt => ["carrick-oci store::an_id_with_two_names_keeps_both" says "it removed something"];
    /// Whoever pulls or reads takes no lock, and a clean-up deletes what a pull has just written (#4367).
    NobodyShares => [
        "carrick-oci locks::a_clean_up_waits_for_a_pull" says "it doesn't wait for a pull",
        "carrick-oci locks::a_pull_waits_for_a_clean_up" says "it doesn't wait for a clean-up",
    ];
    /// A clean-up goes on beside those who pull or read.
    CleansUpBesideOthers => [
        "carrick-oci locks::a_clean_up_waits_for_a_pull" says "it doesn't wait for a pull",
        "carrick-oci locks::a_pull_waits_for_a_clean_up" says "it doesn't wait for a clean-up",
    ];
    /// The lock ends with the pull, though the image that it gave is still open.
    ImagesLetGo => ["carrick-oci locks::a_clean_up_waits_for_an_open_image" says "it doesn't wait for an image"];
    /// Between the look at an ID and the removal of its name, a pull can give that name another image.
    RemovesBesideOthers => ["carrick-oci locks::a_removal_by_id_never_takes_what_came_since" says "the new image has gone"];
}
