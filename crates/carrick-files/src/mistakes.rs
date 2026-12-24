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
}
