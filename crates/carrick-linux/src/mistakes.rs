//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A container's launch doesn't say which image it is for.
    TheImageStaysAtHome => ["carrick-linux container::tests::a_container_takes_its_image_along"
        says "the program's image goes along"];
    /// Whoever starts a container says that nobody can change its root, and its launch doesn't.
    WhatItSaysOfItsRootStaysAtHome => ["carrick-linux container::tests::a_launch_says_whether_its_root_stays" says "what may happen to its root"];
    /// A container's launch doesn't say how many threads and processes it may have.
    TheLimitStaysAtHome => ["carrick-linux container::tests::a_launch_takes_its_limit_along" says "the limit goes along"];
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
    /// `/a/b` is mounted before `/a`, and then `/a` covers it.
    AsSomebodySaysThem => ["carrick-linux container::tests::mounts_go_along_and_the_outer_one_first" says "the outer one comes first"];
    /// Somebody mounts two trees at one path, and only one of them is ever seen.
    TheLastMountWins => ["carrick-linux container::tests::a_place_that_no_mount_can_have_is_named" says "nobody says what is wrong with"];
    /// Somebody mounts a tree over the container's own `/proc`.
    AnyPlaceIsFree => ["carrick-linux container::tests::a_place_that_no_mount_can_have_is_named" says "nobody says what is wrong with"];
    /// Whoever writes to one name of a file doesn't see it under the other.
    AHardLinkIsACopy => ["carrick-linux a_folder_comes_back_as_it_was" says "links: 1"];
    /// The image has a file of the host that isn't in the folder.
    ALinkIsFollowed => ["carrick-linux a_link_out_of_the_folder_isnt_followed" says "somebody followed a link"];
    /// A program that ran as somebody else, whoever started it, runs as root in the image.
    ItRunsAsRoot => ["carrick-linux a_folder_comes_back_as_it_was" says "/z/file2"];
    /// The embedder's folder has a socket, and nobody says that the image has none.
    WhatIsUnfitIsLeftOut => ["carrick-linux what_cant_be_in_an_image_is_named" says "on an `Ok` value"];
    /// The host's order of names decides what the image looks like.
    AsTheHostListsThem => ["carrick-linux packing_twice_gives_the_same_bytes" says "as the host lists the names"];
    /// `/etc/hosts` has the name that some machine had when somebody made the image.
    TheImagesOwnFilesStay => ["carrick-linux carrick_has_files_of_its_own" says "the image's own files stay"];
    /// Whoever opens a named pipe of the image gets a device that nobody has.
    APipeIsADevice => ["carrick-linux a_packer_keeps_its_promises" says "/a/pipe 20640"];
    /// Somebody changes what is packed, and an image from before that is used for ever.
    OtherBytesHaveTheSameVersion => ["carrick-linux other_bytes_have_another_version" says "raise `VERSION`"];
    /// The head of a packed file is damaged, and the kernel gets it.
    NobodyLooksAtTheHead => ["carrick-linux a_damaged_head_is_refused" says "nobody says so"];
}
