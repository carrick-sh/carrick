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
    /// A change of attributes is made from a look in a hold of its own. What somebody else has changed meanwhile is lost.
    AChangeIsMadeFromAnEarlierLook => ["carrick-ladder shelf::two_who_change_other_parts_lose_nothing" says "both are there"];
    // From here on they are in the sketch of a tree in memory: `tests/model/names.rs`.
    /// A rename takes the name out of one folder in one hold, and puts it into the other in the next. Somebody who looks into both finds it nowhere.
    ARenameIsTwoHolds => ["carrick-files trees::many::a_move_beside_whoever_looks" says "it is in neither folder"];
    /// Two folders move into each other at once. Neither is below the top any more.
    FoldersMoveWithoutATurn => ["carrick-files trees::many::two_folders_move_into_each_other" says "a folder is below itself"];
    /// A folder that gets another name in its own folder takes no turn. Another one is on its way into the folder that had the name before, and gets below
    /// itself.
    ARenameInsideTakesNoTurn => ["carrick-files trees::many::the_name_is_another_folder_by_then" says "a folder is below itself"];
    /// Somebody looks whether a file may go, and it goes in the next hold. Meanwhile somebody has opened it.
    TheLookComesBeforeTheHold => ["carrick-files trees::many::an_open_beside_a_remove" says "a file goes that somebody has opened"];
    /// Somebody removes a folder, and a file still moves into it. Nobody finds that file again.
    ARemovedFolderTakesAName => [
        "carrick-files trees::many::a_file_moves_into_a_folder_that_goes" says "a folder is there, and has no name",
        "carrick-files trees::many::a_folder_moves_into_one_that_goes" says "a folder is there, and has no name"];
    /// Whoever wants to open a file or make it hears that it isn't there.
    ItsThereAndTheOpenAreTwoHolds => ["carrick-files trees::many::open_it_or_make_it" says "it's neither opened nor made"];
    /// A name that is given to another file comes to the end of the list. Whoever goes through that finds it twice.
    AReplacedNameIsListedAnew => ["carrick-files trees::many::a_list_beside_a_replaced_name" says "how often a name comes"];
    /// Somebody removes a file by what they have opened, and it has got another name meanwhile. It stays.
    ARenameForgetsWhereItHasPutIt => ["carrick-files trees::many::an_open_file_goes_wherever_it_is" says "it's still there"];
    /// The end of one folder ends the next one, and so on. However many there are, it's one part.
    AFolderEndsInsideAnother => ["carrick-files trees::many::a_tree_ends_in_parts" says "how many folders go in one part"];
    /// No hash comes before the bytes of a name. So a look-up in a large folder compares twenty long names, or more.
    NamesAreOrderedByTheirBytes => ["carrick-ladder no_change_of_a_name_is_a_long_hold" says "too many steps in one hold: a folder"];
    // From here on they are in the sketches of a container's root: `tests/model/layers.rs`, and `a_first_write.rs` beside it.
    /// The last user says that they go, and takes the record out in the next hold. Meanwhile somebody else has opened the file.
    TheLastUserTakesTwoHolds => [
        "carrick-files a_file_is_kept::many::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record",
        "carrick-files a_file_is_kept::ships::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record"];
    /// Whoever opens a file puts its record in, and counts as its user in the next hold. Meanwhile the last user goes, and takes it out.
    TheUserCountsInALaterHold => [
        "carrick-files a_file_is_kept::many::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record",
        "carrick-files a_file_is_kept::ships::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record"];
    /// Whoever starts a program looks whether somebody writes to it, and says in the next hold that it runs.
    TheNoteComesInALaterHold => [
        "carrick-files a_file_is_kept::many::it_runs_or_it_is_written" says "it runs, and somebody writes to it",
        "carrick-files a_file_is_kept::ships::it_runs_or_it_is_written" says "it runs, and somebody writes to it"];
    /// Somebody opens a pipe that has a name, and waits. Then its rights change, or its name, and whoever comes finds another record.
    AChangeMakesAnotherRecord => [
        "carrick-files a_file_is_kept::many::somebody_waits_and_its_rights_change" says "who waits and who comes have two records",
        "carrick-files a_file_is_kept::ships::somebody_waits_and_its_rights_change" says "who waits and who comes have two records",
        "carrick-files a_file_is_kept::many::somebody_waits_and_it_gets_another_name" says "who waits and who comes have two records",
        "carrick-files a_file_is_kept::ships::somebody_waits_and_it_gets_another_name" says "who waits and who comes have two records"];
    /// A file of the image goes, and only its folder says so. Whoever has looked it up before finds what the image has.
    OnlyTheNameIsGone => [
        "carrick-files a_file_is_kept::many::a_look_up_beside_a_write_and_a_remove" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::ships::a_look_up_beside_a_write_and_a_remove" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::many::somebody_waits_and_its_name_goes" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::ships::somebody_waits_and_its_name_goes" says "it has gone, and somebody finds it"];
    /// Whoever writes to a file of the image doesn't say that it has changed. It goes with its last user.
    AWriterSaysNothing => [
        "carrick-files a_file_is_kept::many::a_write_beside_a_last_user" says "what was written is lost",
        "carrick-files a_file_is_kept::ships::a_write_beside_a_last_user" says "what was written is lost"];
    /// Somebody looks whether a folder is empty, and it goes in the next hold. Meanwhile somebody has made a file in it.
    ItWasEmptyBefore => [
        "carrick-files a_folder_over_another::many::a_folder_goes_beside_a_make" says "a folder goes, and somebody has put a name into it",
        "carrick-files a_folder_over_another::ships::a_folder_goes_beside_a_make" says "a folder goes, and somebody has put a name into it"];
    /// A folder of the image has gone, and still takes a name. The image has it, so it seems to be there.
    AGoneFolderTakesAName => [
        "carrick-files a_folder_over_another::many::a_folder_goes_beside_a_make" says "a folder has gone, and has a name in it",
        "carrick-files a_folder_over_another::ships::a_folder_goes_beside_a_make" says "a folder has gone, and has a name in it"];
    /// A folder of the image goes and is made again, and has the number that it had.
    AFolderMadeAgainIsTheOldOne => [
        "carrick-files a_folder_over_another::many::a_folder_is_made_again" says "what the image had is there again",
        "carrick-files a_folder_over_another::ships::a_folder_is_made_again" says "what the image had is there again"];
    /// A name that was gone is made again, and is in the list where the image has it. Whoever has passed that misses the file that has the name now.
    ANameThatWasGoneGetsItsOldPlace => [
        "carrick-files a_folder_over_another::many::a_list_beside_a_name_that_was_gone" says "a file is there all the time, and isn't in the list",
        "carrick-files a_folder_over_another::ships::a_list_beside_a_name_that_was_gone" says "a file is there all the time, and isn't in the list"];
    /// Another file gets a name of the image that is there. The name comes to the end of the list, and somebody finds it twice.
    ATakenNameGetsANewPlace => [
        "carrick-files a_folder_over_another::many::a_list_beside_a_name_that_is_taken" says "how often a name comes",
        "carrick-files a_folder_over_another::ships::a_list_beside_a_name_that_is_taken" says "how often a name comes"];
    /// Folders of the image move without the turn. Two move into each other at once.
    ImageFoldersMoveWithoutATurn => [
        "carrick-files a_folder_over_another::many::two_folders_of_the_image_move_into_each_other" says "a folder is below itself",
        "carrick-files a_folder_over_another::ships::two_folders_of_the_image_move_into_each_other" says "a folder is below itself"];
    /// Whoever climbs to the top takes a folder that the layer says nothing of for the top.
    TheClimbStopsAtTheImage => [
        "carrick-files a_folder_over_another::many::two_folders_of_the_image_move_into_each_other" says "a folder is below itself",
        "carrick-files a_folder_over_another::ships::two_folders_of_the_image_move_into_each_other" says "a folder is below itself"];
    /// A folder of the image has moved, and the way up goes to where the image has it.
    TheWayUpIsTheImages => [
        "carrick-files a_folder_over_another::many::a_folder_of_the_image_moves" says "`..` leads to where the image has it",
        "carrick-files a_folder_over_another::ships::a_folder_of_the_image_moves" says "`..` leads to where the image has it",
        "carrick-files a_folder_over_another::many::two_folders_of_the_image_move_into_each_other" says "a folder is below itself",
        "carrick-files a_folder_over_another::ships::two_folders_of_the_image_move_into_each_other" says "a folder is below itself"];
    /// Two want to write to a file of the image. The second one waits until the first has copied it, and then copies it again.
    WhoeverHasWaitedCopiesAgain => [
        "carrick-files a_first_write::many::two_first_writers" says "one of the two is lost",
        "carrick-files a_first_write::ships::two_first_writers" says "one of the two is lost",
        "carrick-files a_first_write::many::a_cut_beside_a_first_write" says "one of the two is lost",
        "carrick-files a_first_write::ships::a_cut_beside_a_first_write" says "one of the two is lost"];
    /// The copy is there for all before its pages are.
    ACopyIsPutInTooEarly => [
        "carrick-files a_first_write::many::a_reader_beside_a_first_write" says "somebody reads what nobody has copied yet",
        "carrick-files a_first_write::ships::a_reader_beside_a_first_write" says "somebody reads what nobody has copied yet"];
    /// Whoever copies is killed, and the room for the copy never comes back.
    AKilledCopyKeepsItsRoom => [
        "carrick-files a_first_write::many::whoever_copies_is_killed" says "how much room there is",
        "carrick-files a_first_write::ships::whoever_copies_is_killed" says "how much room there is"];
    /// A copy takes no room.
    ACopyIsntCounted => [
        "carrick-files a_first_write::many::no_room_for_the_copy" says "there is no room",
        "carrick-files a_first_write::ships::no_room_for_the_copy" says "there is no room"];
    /// Nobody copies, and a write goes to the image.
    AWriteGoesIntoTheImage => [
        "carrick-files a_first_write::many::two_first_writers" says "the image has changed",
        "carrick-files a_first_write::ships::two_first_writers" says "the image has changed"];
}
