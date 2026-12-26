//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The packed file of an image has its name while somebody still writes it.
    HalfAPackHasAName => ["carrick-oci packed::a_pack_that_was_interrupted_isnt_used" says "half of it has a name"];
    /// Each process that is killed while it packs leaves a file as large as the image, and only a clean-up takes it away.
    HalvesPileUp => ["carrick-oci packed::whoever_packs_next_deletes_the_half" says "more than one half"];
    /// Two processes pack the same image at once, and take twice the disk and the time.
    TwoPackAtOnce => ["carrick-oci packed::two_processes_pack_once" says "it doesn't wait"];
    /// Whoever had to wait for a packed file makes it once more.
    TheSecondDoesntLook => ["carrick-oci packed::two_processes_pack_once" says "it packs once more"];
    /// A packed file whose head is damaged stays, and nobody can start the image again.
    ADamagedPackStays => ["carrick-oci packed::a_damaged_pack_is_made_again" says "BadImage"];
    /// The image has a file that carrick replaces, and every file behind that one has the bytes of the one before it.
    TheNextFileWillDo => ["carrick-oci packed::a_file_that_carrick_replaces_is_passed_over" says "of another file"];
    /// Somebody has packed the image with larger limits, and whoever has smaller ones gets it.
    OnlyThePackerLooksAtTheSize => ["carrick-oci packed::a_packed_file_can_be_too_large" says "larger than allowed"];
    /// The container starts without the image's own command.
    TheSettingsStayBehind => ["carrick-oci packed::a_packed_image_says_how_it_is_started" says "what the image says"];
    /// To make the paths of all files takes long, and nobody can stop it.
    NobodyAsksForPaths => ["carrick-oci packed::whoever_waits_is_asked_between_paths" says "nobody was asked"];
    /// One file has a very long name and many short ones. The long one counts once, and somebody goes along it each time.
    TheFirstNameIsFree => ["carrick-oci packed::a_long_name_counts_for_each_other_one" says "it isn't refused"];
    /// The packed files of images that are gone fill the disk.
    PackedFilesStay => ["carrick-oci packed::a_clean_up_takes_what_nobody_can_name" says "it's still there"];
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
    /// Nobody counts the layers in a manifest before asking for them.
    AnyNumberOfLayers => ["carrick-oci hostile::an_image_with_too_many_layers_is_refused" says "it should have been refused"];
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
    /// A watcher's own pause in the middle of a piece counts against the registry's silence limit.
    WatcherCountsAsSilence => ["carrick-oci hostile::a_watchers_pause_is_not_the_servers_silence"
        says "the watcher's pause counted against the registry"];
    /// A pull has no deadline of its own, so steady pieces, redirects or layers can keep it going for ever.
    APullHasNoDeadline => ["carrick-oci hostile::a_pull_has_a_time_limit"
        says "the pull went on past its limit"];
    /// A pull that waited for `blobs.lock` doesn't check its time limit once the lock is free.
    NoCheckAfterBlobsLock => ["carrick-oci locks::a_pull_checks_its_limit_after_blobs_lock"
        says "the pull went on after blobs.lock"];
    /// Each request rebuilds the TLS setup, so sessions are never resumed across connections.
    NoTlsSessionResumption => ["carrick-oci secure::tls_sessions_are_resumed"
        says "TLS sessions were not resumed"];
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
    /// A layer's tar may be another one than the image's settings say.
    AnyTarWillDo => [
        "carrick-oci tree::a_tar_with_another_digest_is_refused" says "it should have been refused",
        "carrick-oci tree::a_layer_that_changes_is_noticed" says "nobody noticed",
    ];
    /// Whoever reads the files of an image can't be stopped before the end.
    NobodyAsksHere => ["carrick-oci tree::whoever_reads_can_be_stopped" says "of 18"];
    /// Nothing comes out of a long file, and whoever waits isn't asked.
    NobodyAsksForNothing => ["carrick-oci tree::a_long_file_with_nothing_in_it_can_be_stopped"
        says "nobody was asked"];
    /// A piece of a layer has many names in it, and whoever waits isn't asked before the next piece.
    NobodyAsksForNames => ["carrick-oci tree::whoever_waits_is_asked_between_names" says "nobody was asked"];
    /// After an error in the middle of a file, the next one is read from the wrong place.
    GoesOnAfterAnError => ["carrick-oci tree::whoever_reads_can_be_stopped" says "it goes on after an error"];
    /// A small layer can become as many bytes as its maker likes.
    UnpacksForEver => ["carrick-oci tree::a_bomb_is_stopped" says "it should have been stopped"];
    /// A gzip file may be several in a row, and only the first one is read.
    OnlyTheFirstMember => [
        "carrick-oci tree::a_layer_is_packed_in_pieces" says "ends in the middle of a file",
        "carrick-oci tree::a_damaged_file_is_refused" says "it should have been refused",
    ];
    /// If the disk can't read a layer, the layer is called a bad one.
    TheDiskIsNeverToBlame => ["carrick-oci tree::a_disk_that_fails_says_so" says "nobody can unpack the layer"];
    /// A layer that is packed with zstd is read as if it weren't packed.
    ZstdIsATarToo => ["carrick-oci tree::a_layer_in_zstd_is_refused" says "ends in the middle of a head"];
    /// The sum over a tar's head is no matter.
    AnyChecksumWillDo => ["carrick-oci tree::a_damaged_archive_is_refused" says "it should have been refused"];
    /// A tar's extended head may be as long as all names together. Its lines take many times the memory of their text.
    AnyHeadWillDo => [
        "carrick-oci tree::a_damaged_archive_is_refused" says "an extended head of more than",
        "carrick-oci no_archive_stops_us_or_takes_too_much" says "no head was too long",
        "carrick-oci the_worst_archives_take_what_they_may" says "it took",
    ];
    /// A number that has no room in its field in octal digits isn't read.
    EveryNumberIsOctal => ["carrick-oci tree::a_binary_number_is_a_number" says "a number that is none"];
    /// A layer may have as many files as its maker likes, and each one takes memory.
    AnyNumberOfNames => [
        "carrick-oci tree::too_many_names_are_refused" says "it should have been refused",
        "carrick-oci the_worst_archives_take_what_they_may" says "it took",
    ];
    /// A layer may name the same folder as often as its maker likes, and each time somebody goes all the way there.
    NamesAgainAreFree => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// So does a layer that says something else about one folder again and again. Each time it brings more.
    AttributesAgainAreFree => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// A name counts for 512 bytes, however long it is.
    NamesAreShort => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// The folders on the way to a file cost nothing, however many there are.
    WaysAreFree => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// Neither does it to follow a link.
    LinksAreFree => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// Neither does an extended head, and there needn't be a file behind it.
    HeadsAloneAreFree => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// Nor does one that is for all files.
    HeadsForAllAreFree => ["carrick-oci tree::too_many_names_are_refused" says "it should have been refused"];
    /// Nobody is asked while the list of all files is made.
    NobodyAsksForTheList => ["carrick-oci tree::whoever_waits_is_asked_between_names"
        says "nobody was asked for the list"];
    /// To follow the links of the layers below takes long, and nobody can stop it.
    NobodyAsksForRights => ["carrick-oci tree::whoever_waits_is_asked_between_links" says "nobody was asked"];
    /// A folder in the place of a link to a private one belongs to root.
    APrivateFolderIsRoots => ["carrick-oci tree::a_folder_in_the_place_of_a_link_keeps_the_owner"
        says "it belongs to somebody else"];
    /// Everybody can look into it.
    APrivateFolderIsOpen => [
        "carrick-oci tree::a_folder_in_the_place_of_a_link_keeps_the_mode" says "it has other rights",
        "carrick-oci random::random_layers_are_as_the_model_says" says "we alone have",
    ];
    /// A layer removes a link, and yet its new folder there gets the rights of what the link led to.
    ARemovedLinkHasRights => ["carrick-oci tree::a_folder_in_the_place_of_a_link_keeps_the_mode"
        says "the layer has removed the link"];
    /// An extended head stays in memory while the next one is read.
    TheOldHeadStays => ["carrick-oci the_worst_archives_take_what_they_may" says "it took"];
    /// `f` with the first part `p/q` is just `f`, unless there are two zeros behind `ustar`.
    OnlyOneVersionHasAPrefix => ["carrick-oci tree::rules_are_dockers_or_said"
        says "name-in-two-parts-of-another-version"];
    /// GNU's long name is empty, and the file is taken for the root.
    NoNameIsTheRoot => ["carrick-oci tree::rules_are_dockers_or_said" says "long-names-of-gnu-that-are-empty"];
    /// The archives of `star` have two times behind the first part of a name, and it gets them too.
    ATimeIsPartOfAName => ["carrick-oci tree::rules_are_dockers_or_said" says "name-in-two-parts-of-star"];
    /// A few old archives of Go say that they are GNU's, and have a name in two parts. Its first part is lost.
    AnOldNameHasOnePart => ["carrick-oci tree::rules_are_dockers_or_said" says "name-in-two-parts-in-a-head-of-gnu"];
    /// GNU's own archives have two times in that place, and each is taken for a folder.
    ATimeIsPartOfAnOldName => ["carrick-oci tree::rules_are_dockers_or_said" says "times-in-a-head-of-gnu"];
    /// Something else is there, and it needn't be text.
    AnyBytesArePartOfAnOldName => ["carrick-oci tree::rules_are_dockers_or_said" says "no-text-in-a-head-of-gnu"];
    /// GNU's tar writes devices too.
    OnlyPosixHasDevices => ["carrick-oci tree::rules_are_dockers_or_said" says "devices-in-a-head-of-gnu"];
    /// The head has no room for the length of a very large file, and what it says there counts.
    TheHeadsOwnSizeCounts => ["carrick-oci tree::rules_are_dockers_or_said" says "length-in-an-extended-head"];
    /// A link that begins with `/` leads to somewhere in its own folder.
    TheRootOfALinkIsItsFolder => ["carrick-oci tree::rules_are_dockers_or_said"
        says "in-its-own-link-to-the-root-from-further-down"];
    /// A name that no archive may have gets into the tree through a link.
    ALinksTextIsTrusted => ["carrick-oci tree::a_links_text_is_no_way_around_the_rules"
        says "it should have been refused"];
    /// A name may lead upwards.
    DotsAreAName => [
        "carrick-oci tree::a_name_with_dots_is_refused" says "it should have been refused",
        "carrick-oci tree::an_error_shows_a_name_as_plain_text" says "it should have been refused",
    ];
    /// The image's root belongs to whoever an archive says.
    TheRootIsAsItSays => ["carrick-oci tree::the_root_belongs_to_root" says "left: (448, 5, 6)"];
    /// A second name for a file removes the extended attributes that the first one has brought.
    ASecondNameForgets => ["carrick-oci tree::attributes_are_all_there" says "left: [([117, 115, 101, 114, 46, 108]"];
    /// What a layer removes, it also removes from itself.
    AWhiteoutHidesItsOwnLayer => [
        "carrick-oci tree::rules_are_dockers_or_said" says "whiteout-after-its-own",
        "carrick-oci random::random_layers_are_as_the_model_says" says "we alone have",
    ];
    /// A folder that hides all from below hides what its own layer has too.
    OpaqueHidesItsOwnLayer => [
        "carrick-oci tree::rules_are_dockers_or_said" says "opaque-after-its-own",
        "carrick-oci random::random_layers_are_as_the_model_says" says "we alone have",
    ];
    /// A name that was removed once can't come back (#3584).
    ARemovedNameStaysRemoved => [
        "carrick-oci tree::rules_are_dockers_or_said" says "a-removed-name-comes-back",
        "carrick-oci random::random_layers_are_as_the_model_says" says "we alone have",
    ];
    /// A second name for a file is only looked for in its own layer.
    AHardLinkToALowerLayerIsLost => [
        "carrick-oci tree::rules_are_dockers_or_said" says "hard-link-into-a-lower-layer",
        "carrick-oci random::random_layers_are_as_the_model_says" says "it's another name for a file that isn't there",
    ];
    /// A way through links may have as many steps as its maker likes.
    ALongWayWillDo => ["carrick-oci tree::rules_are_dockers_or_said" says "behind-41-links"];
    /// A file's bytes begin where somebody has stopped reading the one before.
    WhereTheLastOneEnded => ["carrick-oci tree::contents_come_once_and_in_order" says "in pieces of 1"];
    /// Whoever reads a file also gets what stands behind it in the layer.
    AFileHasNoEnd => ["carrick-oci tree::a_file_ends_where_it_ends" says "left: [97, 97, 97, 0"];
}
