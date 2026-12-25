//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A container's launch doesn't say which image it is for.
    TheImageStaysAtHome => ["carrick-linux container::tests::a_container_takes_its_image_along"
        says "the program's image goes along"];
    /// A folder's names come in some other order, and whoever looks for one in the middle doesn't find it.
    NamesAreNotSorted => ["carrick-linux names_are_sorted_by_bytes" says "aren't sorted"];
    /// An archive has a name in some old encoding, and nobody can make an image of it.
    OnlyTextIsAName => ["carrick-linux a_name_needs_no_text" says "a name of any bytes"];
    /// A program that maps a file sees something behind its end.
    TheLastPageHasMore => ["carrick-linux nothing_lies_between_two_files" says "behind the end of a file"];
    /// So does one if the packed file was longer once.
    WhatWasThereStays => ["carrick-linux nothing_lies_between_two_files" says "behind the end of a file"];
    /// `echo hello` in a container writes an empty line.
    OnlyItsNameGoesAlong => ["carrick-linux container::tests::a_container_says_what_to_run" says "what the kernel gets to run"];
    /// `docker run image help` runs `help`, and not the image's own program with that word.
    TheCommandReplacesAll => ["carrick-linux container::tests::an_image_says_how_it_is_started"
        says "what was behind the entry point"];
    /// An image wants to run as `nobody`, and runs as root without a word.
    AnotherUserIsRoot => ["carrick-linux container::tests::another_user_is_refused_until_somebody_says_root"
        says "nobody said so"];
    /// Whoever starts a container sets a variable, and the program gets the image's.
    TheFirstVariableCounts => ["carrick-linux container::tests::whoever_starts_it_has_the_last_word"
        says "the last one counts"];
    /// An image says `HOME=`, and its program doesn't know where its home is.
    AnEmptyHomeStays => ["carrick-linux container::tests::whoever_starts_it_has_the_last_word"
        says "an empty HOME is none"];
    /// Whoever writes to one name of a file doesn't see it under the other.
    AHardLinkIsACopy => ["carrick-linux a_folder_comes_back_as_it_was" says "links: 1"];
    /// The image has a file of the host that isn't in the folder.
    ALinkIsFollowed => ["carrick-linux a_link_out_of_the_folder_isnt_followed" says "somebody followed a link"];
    /// A program that ran as somebody else, whoever started it, runs as root in the image.
    ItRunsAsRoot => ["carrick-linux a_folder_comes_back_as_it_was" says "/z/file2"];
    /// The embedder's folder has a socket, and nobody says that the image has none.
    WhatIsUnfitIsLeftOut => ["carrick-linux what_cant_be_in_an_image_is_named" says "on an `Ok` value"];
    /// Whoever reads files out of an archive has to go through it once for each.
    ContentsComeByName => ["carrick-linux contents_are_asked_for_in_their_order" says "in another order"];
    /// The host's order of names decides what the image looks like.
    AsTheHostListsThem => ["carrick-linux packing_twice_gives_the_same_bytes" says "as the host lists the names"];
    /// A file's number depends on what was added before it, so two packs of one tree differ.
    WhoCameFirstIsFirst => ["carrick-linux who_was_added_first_shows_nowhere" says "somebody sees which folder came first"];
    /// `/etc/hosts` has the name that some machine had when somebody made the image.
    TheImagesOwnFilesStay => ["carrick-linux carrick_has_files_of_its_own" says "the image's own files stay"];
    /// Whoever opens a named pipe of the image gets a device that nobody has.
    APipeIsADevice => ["carrick-linux a_packer_keeps_its_promises" says "/a/pipe 20640"];
    /// Somebody changes what is packed, and an image from before that is used for ever.
    OtherBytesHaveTheSameVersion => ["carrick-linux other_bytes_have_another_version" says "raise `VERSION`"];
    /// An image without an end fills the disk.
    AnyAmountIsPacked => ["carrick-linux pack::tests::an_image_that_no_machine_can_map_is_refused" says "with /, the image is too large"];
    /// The room for all texts is as large as the names need, and a file's bytes lie where the links lead. Nobody sees it in a
    /// small image, because the texts are filled up to a page.
    LinksTakeNoRoom => ["carrick-linux long_texts_have_room" says "a long text has lost its room"];
    /// The same with the names.
    NamesTakeNoRoom => ["carrick-linux long_texts_have_room" says "a long text has lost its room"];
    /// The head of a packed file is damaged, and the kernel gets it.
    NobodyLooksAtTheHead => ["carrick-linux a_damaged_head_is_refused" says "nobody says so"];
}
