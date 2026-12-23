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
}
