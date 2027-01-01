//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A folder's last name is there for whoever lists it, and for nobody who asks for it.
    ASearchMissesTheLastName => ["carrick-ladder every_name_is_found_and_no_other" says "is in a folder of"];
    /// Whoever asks a folder for a name gets a file of the next folder.
    ASearchGoesNextDoor => ["carrick-ladder a_lookup_never_leaves_its_folder" says "is in the folder next to it"];
    /// One wrong number in an image stops the kernel, and with it all that runs in this machine.
    ANumberIsTrusted => [
        "carrick-ladder each_word_changed" says "an image has what it says",
        "carrick-ladder any_numbers_get_an_answer" says "an image has what it says"];
    /// A folder is in two places, or below itself. Whoever goes through all of it never ends.
    AnyWayIsRight => [
        "carrick-ladder a_folder_says_the_way_to_it" says "this isn't the way to it",
        "carrick-ladder two_wrong_numbers_are_damage" says "nobody hears of it"];
    /// Above the root, a program hears of an I/O error.
    TheRootHasNoParent => ["carrick-ladder the_roots_parent_is_the_root" says "the root is in itself"];
    /// Each part of a list begins with the last name of the part before it.
    AMarkIsTheNameItself => ["carrick-ladder list_goes_on_where_it_was" says "went on somewhere else"];
    /// A folder is damaged so that a search misses some of its names, and nobody hears of it.
    AnyOrderWillDo => ["carrick-ladder names_out_of_order_are_noticed" says "one after the other"];
    /// The same, if the list was broken off between the two.
    ACallForgetsTheOrder => ["carrick-ladder names_out_of_order_are_noticed" says "in two parts"];
    /// A program hears that it has got as many bytes as it asked for, and takes what was in its memory for the file's.
    ReadGoesPastTheEnd => ["carrick-ladder a_read_ends_with_the_file" says "how many bytes it got"];
    /// A link's text goes on behind a zero, where the text of every path ends.
    AZeroIsALetter => ["carrick-ladder a_zero_in_a_link_is_damage" says "a zero in the middle"];
    /// A program that opens a folder and reads it hears that it's at the end.
    AFolderReadsAsAnEmptyFile => ["carrick-ladder another_kind_is_an_answer" says "a folder isn't read"];
    /// A program that asks how long a link's text is makes no room for it.
    ALinkHasNoSize => ["carrick-ladder attr_says_what_was_packed" says "what link is"];
    /// A program that copies a tree doesn't see that two names are one file, and copies it twice.
    EachFileHasOneName => ["carrick-ladder attr_says_what_was_packed" says "what folder is"];
    /// A tree has one file less than there are, because its root has no name.
    NobodyCountsTheRoot => ["carrick-ladder whatever_is_in_a_tree_knows_how_much_there_is" says "how much there is around /"];
    /// A text or a folder can be started as a program.
    AnythingRuns => ["carrick-ladder attr_says_what_was_packed" says "what folder is"];
    /// When memory runs out, a program hears that its image is broken.
    NoMemoryIsDamage => ["carrick-ladder without_memory_nothing_is_damaged" says "no memory for a link's way"];
    /// A file operation skips the planted wait gate, so stumble and kills can't stop there.
    AFileWaitIsSkipped => [
        "carrick-ladder every_file_op_waits_and_hears_a_kill" says "waits at",
        "carrick-ladder a_kill_ends_file_and_page_waits" says "folder_numbers has no file waits"];
    /// `..` and `called` at the root of a mounted tree stay inside the mount instead of crossing up.
    DotsStayInTheMount => ["carrick-ladder a_mount_crosses_both_ways" says "crosses up out of mount"];
    /// `Place::same` ignores the mount number, conflating the same image mounted in two places.
    PlaceSameIgnoresMount => ["carrick-ladder a_mount_matches_folder_and_name" says "same image mounted elsewhere"];
    /// `Mounts::mounted_on` matches by name alone and ignores which folder the mount sits in.
    AMountMatchesByNameAlone => ["carrick-ladder a_mount_matches_folder_and_name" says "different folder must not match mount"];
    /// `Shown::anew` mutates the old text in place so a mid-way failure leaves half a text behind.
    HalfATextIsAText => ["carrick-ladder made_up_tests::shown_keeps_old_text_when_refresh_fails" says "old complete text"];
    /// `Node::list` stops on an empty portion even when `MadeUp::list` returned `More::Yes`.
    AnEmptyPortionIsTheEnd => ["carrick-ladder made_up_tests::made_up_list_continues_past_empty_portion" says "entries after empty portion"];
    /// `Mounts::mount` checks only the parent folder's birth and ignores the covered node's birth.
    MountIgnoresCoveredBirth => ["carrick-ladder made_up_tests::toy_made_up_tree_on_a_mount" says "mount on child with birth must be refused"];
    /// A name from one tree goes into a folder of another, which has never heard of that file.
    AFileGoesToAnotherTree => ["carrick-ladder shelf::a_file_stays_in_its_tree" says "it's in another tree"];
    /// A mark may be any number, so programs see a negative one, and a tree over another has no bit left.
    AMarkTakesAllBits => ["carrick-ladder a_mark_has_two_bits_to_spare" says "nobody can have got it"];
    /// Two names of one file are two files, so nobody knows that they are the same.
    EachNameIsAFile => ["carrick-ladder shelf::two_names_of_a_file_are_two_entries" says "it's one file"];
    /// A new name goes into the file that gets it, and not into the folder that was asked for.
    AFileIsItsOwnFolder => ["carrick-ladder shelf::two_names_of_a_file_are_two_entries" says "NoFolder"];
}
