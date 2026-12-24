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
    /// A layer that is packed with zstd is no layer.
    NoZstd => ["carrick-oci pull::a_layer_comes_in_one_of_three_ways" says "all of these are layers"];
    /// Whoever a registry sends us to gets its token.
    TokenGoesAlong => ["carrick-oci hostile::a_redirect_gets_no_token" says "somebody else got the token"];
    /// A pull asks for one token, and ends when that has run out.
    OneTokenForAll => ["carrick-oci hostile::a_token_may_run_out" says "status: 401"];
    /// What the token server said is in the error, and a part of the token with it.
    SaysWhatTheTokenIs => ["carrick-oci hostile::a_registry_that_wants_a_login_is_refused" says "a token is in this"];
    /// A manifest goes into memory, however long it is.
    AnyLengthWillDo => ["carrick-oci hostile::a_document_that_is_too_long_is_refused" says "its bytes have another digest"];
    /// Nobody adds up what the layers have before the first one is asked for.
    ImageOfAnySize => ["carrick-oci hostile::an_image_that_is_too_large_is_refused" says "it should have been refused"];
    /// A registry may send us from https to http.
    LeavesHttps => ["carrick-oci registry::tests::an_address_is_looked_at_first" says "http://ghcr.io/x: Ok("];
    /// An image that has no list is taken for any CPU.
    AnyCpuWillDo => ["carrick-oci pull::an_image_for_another_cpu_is_an_error" says "it should have been refused"];
    /// A pull takes a file in the store for good if it's as long as it should be. So it never mends one.
    LengthIsEnough => ["carrick-oci store::a_pull_mends_a_damaged_image" says "bytes have another digest than its name says"];
    /// A registry that sends a byte now and then keeps a pull for ever, and nobody can stop it.
    DripsForEver => ["carrick-oci hostile::a_registry_that_drips_is_given_up" says "we waited for these to the end"];
    /// A layer's body has no deadline.
    ABodyHasNoDeadline => ["carrick-oci hostile::a_registry_that_drips_is_given_up" says "we waited for these to the end"];
    /// Whoever watches hears of nothing before the next piece of a layer is whole.
    NobodyLooksUp => ["carrick-oci hostile::a_slow_layer_can_be_stopped" says "nobody could stop it"];
    /// Nobody looks at the certificate of a server. Then anybody on the way can be the registry.
    AnyCertificateWillDo => ["carrick-oci secure::only_the_right_certificate_will_do" says "wrong with these certificates"];
    /// A manifest is checked less strictly.
    ReadsLoosely => ["carrick-oci hostile::an_image_that_is_too_large_is_refused" says "it should have been refused at once"];
    /// A layer that a manifest names twice is also read twice.
    ReadsEachRepeat => ["carrick-oci pull::a_layer_may_be_there_twice" says "it was read again for each time"];
    /// An error has the registry's text in it as it came.
    PrintsAnything => ["carrick-oci hostile::an_error_is_plain_text" says "this moves the cursor"];
    /// A clean-up deletes whatever lies in the folder for halves.
    PartialIsAllOurs => ["carrick-oci store::a_clean_up_deletes_what_nobody_needs" says "files: 3, bytes: 4"];
}
