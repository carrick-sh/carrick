//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A long file comes page by page, because nobody has said that it will be read.
    AReadTellsTheHostNothing => ["carrick-ladder objects::soon::a_file_that_is_read_twice_is_wanted_once" says "all of a file"];
    /// Whoever reads the list of mounts finds one that no path leads to.
    ATreeKeptApartIsListed => ["carrick-ladder a_tree_kept_apart_is_in_no_list" says "the list of mounts has a tree"];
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
    /// A program maps a file of an image to write, and gets the pages that every other container of that image has too.
    AnImageMayBeWritten => ["carrick-ladder an_image_hears_a_question_and_keeps_nothing" says "a file of an image is mapped to write"];
    /// Whoever looks at a name in an image sees what its folder is. So a file passes for a folder.
    ALookSeesItsFolder => ["carrick-ladder an_image_hears_a_question_and_keeps_nothing" says "the look sees another node"];
    // From here on they are in the names of a tree in memory: `names.rs`.
    /// A rename takes the name out of one folder in one hold, and puts it into the other in the next. Somebody who looks into both finds it nowhere.
    ARenameIsTwoHolds => ["carrick-files trees::many::a_move_beside_whoever_looks" says "it is in neither folder"];
    /// Somebody asks what an open file is called by now, and only a folder ever knows that.
    OnlyAFolderKnowsItsName => ["carrick-ladder memory::an_open_file_knows_its_name" says "a file knows what it's called"];
    /// Two folders move into each other at once. Neither is below the top any more.
    FoldersMoveWithoutATurn => ["carrick-files trees::many::two_folders_move_into_each_other" says "a folder is below itself"];
    /// Whoever moves a folder is killed as they wait for the turn. They move it all the same, without the turn and without a climb.
    AKilledOneMovesItsFolder => ["carrick-files trees::many::whoever_waits_to_move_a_folder_is_killed" says "a folder is below itself"];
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
    /// Whoever lists a folder and renames each name goes on for ever.
    AListHasNoEnd => [
        "carrick-ladder memory::a_list_ends_where_the_folder_ended" says "a list ends after the names there were",
        "carrick-files trees::many::a_list_that_renames_what_it_gets" says "a name that it has given itself",
    ];
    /// A name gets other letters, and its file says that nothing has changed.
    OtherLettersLeaveTheFilesTimes => ["carrick-ladder memory::letters_that_are_the_same" says "other letters set the file's time"];
    /// The same, and the folder says so.
    OtherLettersLeaveTheFoldersTimes => ["carrick-ladder memory::letters_that_are_the_same" says "other letters set the folder's time"];
    /// A name that is given to another file comes to the end of the list. Whoever goes through that finds it twice.
    AReplacedNameIsListedAnew => ["carrick-files trees::many::a_list_beside_a_replaced_name" says "how often a name comes"];
    /// Somebody removes a file by what they have opened, and it has got another name meanwhile. It stays.
    ARenameForgetsWhereItHasPutIt => ["carrick-files trees::many::an_open_file_goes_wherever_it_is" says "it's still there"];
    /// A file has thousands of attributes, and all of them end at once. Nobody else gets the CPU meanwhile.
    AttributesEndAtOnce => ["carrick-ladder attributes::many_of_them_end_in_parts" says "all of them end in one go"];
    /// Whoever wants to be the first to set an attribute looks in one hold, and sets it in the next.
    WhetherItsThereIsAskedBefore => [
        "carrick-files trees::many::two_set_the_same_attribute" says "both have set it, or nobody",
        "carrick-files trees::ships::two_set_the_same_attribute" says "both have set it, or nobody"];
    /// Two set the first attribute of a file, and the second one's record takes the place of the first one's.
    TheSecondRecordTakesThePlace => [
        "carrick-files trees::many::two_set_the_first_attribute" says "both have set one",
        "carrick-files trees::ships::two_set_the_first_attribute" says "both have set one"];
    /// One personality sees and changes what the other one has written at a file.
    BothSeeTheSameAttributes => ["carrick-ladder attributes::they_belong_to_the_file" says "the other one's name is free here"];
    /// A program fills all memory with attributes, and nobody pays for it.
    AttributesCountForNobody => ["carrick-ladder attributes::nothing_of_them_stays" says "whose memory"];
    /// Somebody has limited the files of a tree, and attributes take as much as they like.
    AttributesTakeNoFiles => ["carrick-ladder attributes::they_count_as_files" says "what they take"];
    /// A longer value has no room, since the old one still counts.
    ANewValueNeedsRoomBesideTheOld => ["carrick-ladder attributes::they_count_as_files" says "the old value makes room for the new one"];
    /// All files in memory have as much as they may, and a file still gets one more attribute.
    ANewAttributeNeedsNoRoom => ["carrick-ladder attributes::they_take_room_as_pages_do" says "there is always room for a new one"];
    /// The same for a longer value.
    ALongerValueNeedsNoRoom => ["carrick-ladder attributes::they_take_room_as_pages_do" says "there is always room for a longer value"];
    /// A name has gone, and a program hears that its list needs more room than it does.
    ANameThatGoesIsStillCounted => ["carrick-ladder attributes::attributes_come_and_go" says "how long they are, without one"];
    /// A list has them from the first to the last, and not as on Linux.
    AttributesAreListedForwards => ["carrick-ladder attributes::attributes_come_and_go" says "the order"];
    /// An attribute can't be set since its name is taken, and the file looks changed.
    ARefusedChangeSetsTheTime => ["carrick-ladder attributes::a_look_decides" says "a refused change sets no time"];
    /// The end of one folder ends the next one, and so on. However many there are, it's one part.
    AFolderEndsInsideAnother => ["carrick-files trees::many::a_tree_ends_in_parts" says "how many folders go in one part"];
    /// No hash comes before the bytes of a name. So a look-up in a large folder compares twenty long names, or more.
    NamesAreOrderedByTheirBytes => ["carrick-ladder no_change_of_a_name_is_a_long_hold" says "too many steps in one hold: a folder"];
    /// A long name takes as many steps as a short one. So the longest hold is longer than the count says.
    ACompareCountsNoSteps => [
        "carrick-ladder no_change_of_a_name_is_a_long_hold" says "a long name counts as long as it takes",
        "carrick-ladder no_change_of_a_name_with_letters_is_a_long_hold" says "a long name counts as long as it takes",
    ];
    /// A name from one tree goes into a folder of another, which has never heard of that file.
    AFileGoesToAnotherTree => ["carrick-ladder shelf::a_file_stays_in_its_tree" says "it's in another tree"];
    /// Whoever moves a folder is killed in the middle of a long climb, and goes on to the top.
    AClimbIsDeaf => ["carrick-ladder memory::a_climb_hears_a_kill" says "a climb goes on after a kill"];
    /// What a program writes to a file in memory counts for nobody.
    ATreesBytesCountForNobody => ["carrick-ladder bytes::bytes_have_a_limit_and_an_owner" says "whose memory the bytes are"];
    /// A program writes to a file, and its times stay as they were.
    AWriteLeavesTheTimes => ["carrick-ladder bytes::times_come_before_the_first_byte" says "the time while a write goes on"];
    /// The times come when a write is over. So somebody who looks at a long one sees a file that grows and that nobody has written to.
    TheTimesComeAtTheEnd => ["carrick-ladder bytes::times_come_before_the_first_byte" says "the time while a write goes on"];
    /// A write, or a cut, asks the clock and waits for the file's turn then. Whoever was faster has a later time, and the file's goes backwards.
    TheTimeIsFromBeforeTheTurn => ["carrick-ladder bytes::whoever_is_later_brings_a_later_time" says "the time of whoever came last"];
    /// Somebody sets a file's times by hand, and a write through a mapping from before that comes back at the next look.
    ATimeByHandForgetsTheTouch => ["carrick-ladder bytes::a_write_through_a_mapping_has_a_time" says "the one that was set last"];
    /// A file gets longer than whoever writes to it may make it.
    AWriteForgetsItsEnd => ["carrick-ladder bytes::what_cant_be_written" says "up to the end that it may have"];
    /// A limit that isn't a whole number of pages gives less than somebody asked for.
    ALimitIsRoundedDown => ["carrick-ladder bytes::a_limit_ends_with_a_page" says "more than one page"];
    /// `statfs` doesn't count what the files of other trees have taken.
    OtherFilesTakeNothing => ["carrick-ladder bytes::what_others_have_isnt_free" says "the other tree has all that files may have"];
    /// `statfs` doesn't count what programs have taken.
    OtherMemoryTakesNothing => ["carrick-ladder bytes::what_others_have_isnt_free" says "nobody has more than a few pages"];
    /// Whoever asks before a change hears that no program has the file mapped, and one has.
    ALookSeesNoMapping => ["carrick-ladder bytes::a_look_says_whether_it_is_mapped" says "what a look sees"];
    /// The same for whoever makes it shorter.
    ACutSeesNoMapping => ["carrick-ladder bytes::a_look_says_whether_it_is_mapped" says "what a look at a cut sees"];
    /// The host brings what lies behind a file in its image, and nobody has asked for it.
    AReadWantsTheNextFileToo => ["carrick-ladder objects::soon::a_read_wants_no_more_than_the_file" says "only the file's own"];
    /// Somebody copies from a file's end on. Nothing comes, and the other file has a new time.
    ACopyOfNothingSetsTheTimes => ["carrick-ladder bytes::a_file_gets_another_ones_bytes" says "the time after a copy of nothing"];
    /// A copy takes the same bytes of the other file for each page.
    ACopyReadsOnePlace => ["carrick-ladder bytes::a_file_gets_another_ones_bytes" says "up to the end"];
    /// The file that is copied can't be read, and whoever copies it hears that it's empty.
    ADamagedFileIsAnEmptyOne => ["carrick-ladder shelf::a_copy_hears_of_damage" says "nothing of it can be read"];
    /// The same for what has no bytes at all.
    AFolderIsCopiedAsAnEmptyFile => ["carrick-ladder bytes::a_copy_says_which_file_is_at_fault" says "a folder has no bytes"];
    /// Somebody copies a file of an image, and the host hears of no page before it's touched.
    ACopyTellsTheHostNothing => ["carrick-ladder objects::soon::a_copy_says_what_it_will_read" says "the stretches of a copy"];
    /// Pages come from a file, and another writer fills the pipe first. They still count as gone, and the next call goes on behind them.
    WhatWasReadCounts => ["carrick-ladder piped::somebody_is_faster_than_a_files_pages" says "nothing went"];
    /// A tree is full in the middle of a pipe's bytes. What had no room is in neither of the two.
    WhatTheFileDoesntTakeIsLost => ["carrick-ladder piped::a_pipe_goes_into_a_file" says "the tree is full"];
    /// Whoever puts a pipe's bytes into a file takes the file's turn before it has seen that there are any. So it waits for somebody's long write, although it mustn't wait.
    ASpliceAsksTheFileFirst => ["carrick-ladder piped::an_empty_pipe_is_seen_without_the_file" says "it waits for somebody's write to the file"];
    /// Somebody has seen bytes in a pipe, and a reader takes them before it has the file's turn. It says 0, and a program takes that for the end of the pipe.
    WhoeverComesTooLateHearsOfAnEnd => ["carrick-ladder piped::a_reader_is_faster_than_the_files_turn" says "nothing went"];
    /// There was room for two pages of a file, and only one goes in. The call waits for a reader with the other one.
    ItWaitsWithItsSecondPage => ["carrick-ladder piped::one_page_of_two_goes_in" says "it waits, and a page has gone in"];
    /// The same, and the call says that it has to wait, as if nothing had gone.
    PartOfAFileIsNothing => ["carrick-ladder piped::one_page_of_two_goes_in" says "4096 bytes"];
    /// A file's second page can't be read, and so nobody gets the first one either.
    ABadPageTakesTheOthersAlong => ["carrick-ladder piped::a_bad_page_comes_after_a_good_one" says "4096 bytes"];
    /// Whoever sleeps at an empty pipe for a file hears no signal there.
    ASleepAtAPipeHearsNoSignal => ["carrick-ladder piped::a_signal_ends_a_sleep_at_a_pipe" says "it sleeps, and a signal is there"];
    /// One call puts a whole file into a pipe, however long that is.
    ALongFileNeverPauses => ["carrick-ladder piped::a_call_takes_no_more_than_the_largest_pipe" says "1048576 bytes"];
    /// A look sees every file empty.
    ALookSeesNoSize => ["carrick-ladder bytes::bytes_stay_with_the_file" says "how long it is"];
    /// A link in a tree in memory or in a layer says that it's empty.
    ANewLinkHasNoSize => [
        "carrick-ladder memory::a_link_leads_somewhere" says "a link's size",
        "carrick-ladder layer::a_link_leads_somewhere" says "a link's size"];
    /// A link may lead to nothing at all, and its way may be longer than any program can read.
    ALinkLeadsAnywhere => ["carrick-ladder memory::a_link_leads_somewhere" says "no link leads there"];
    /// A file gets one more name, and says that it has as many as before. Its first name that goes takes it away.
    ASecondNameIsNoLink => [
        "carrick-ladder memory::a_file_has_more_than_one_name" says "how many names it has",
        "carrick-ladder layer::second_names::a_file_has_more_than_one_name" says "how many names it has"];
    /// A file of an image gets a name that the image knows nothing of. Once that is the last one, it can't go without memory.
    ASecondNameBringsNoRoom => [
        "carrick-ladder layer::second_names::a_last_name_goes_without_memory" says "the room came before the hold",
        "carrick-files a_file_is_kept::many::one_more_name_beside_the_last_remove" says "has no room to go"];
    /// Somebody still has a file whose last name has gone, and gives it a new one.
    WhatHasGoneGetsAName => [
        "carrick-ladder memory::a_file_has_more_than_one_name" says "a file without a name gets one",
        "carrick-files trees::many::one_more_name_beside_a_remove" says "a file without a name gets one",
        "carrick-ladder layer::second_names::not_every_file_gets_a_second_name" says "a file without a name gets one",
        "carrick-files a_file_is_kept::many::one_more_name_beside_the_last_remove" says "a file without a name gets one"];
    /// A file has a great many names, and nobody pays for what they take.
    ASecondNameCountsNothing => [
        "carrick-ladder memory::a_file_has_more_than_one_name" says "what more names take",
        "carrick-ladder memory::each_name_is_one_of_its_files" says "a full tree takes one more name",
        "carrick-ladder layer::second_names::second_names_count_and_leave_nothing" says "second names count"];
    /// A file whose last name has gone is still there for whoever has it open, and its tree counts it no more. So nobody ever finds the tree full.
    WhatHasNoNameIsNoFile => ["carrick-ladder memory::a_tree_has_no_more_files_than_it_may" says "somebody has it open"];
    /// A file without a name takes no place in its tree. So nobody ever finds the tree full of them.
    ANamelessFileTakesNoPlace => ["carrick-ladder memory::a_full_tree_of_files_without_a_name" says "one without a name takes a place too"];
    /// A full tree can't give a file its first name, although the file has a place in it.
    AFirstNameTakesAPlaceToo => ["carrick-ladder memory::a_full_tree_of_files_without_a_name" says "its first name takes no other place"];
    /// Whoever made the file said that it never gets a name, and it gets one.
    AnyNamelessFileGetsAName => ["carrick-ladder memory::a_file_without_a_name_may_get_one" says "this one never gets a name"];
    /// A file had its first name, and that has been removed. It gets another first one.
    AFirstNameMayComeAgain => ["carrick-ladder memory::a_file_without_a_name_may_get_one" says "its last name has gone"];
    /// A file that is in no folder says that it's the top of its tree.
    ANamelessFileIsTheRoot => ["carrick-ladder memory::a_file_without_a_name_may_get_one" says "it's in no folder"];
    /// The same two of a container's root.
    AnyNamelessFileOfALayerGetsAName => ["carrick-ladder layer::nameless::a_new_file_without_a_name_may_get_one" says "this one never gets a name"];
    AFirstNameInALayerMayComeAgain => [
        "carrick-ladder layer::nameless::a_new_file_without_a_name_may_get_one" says "its last name has gone",
        "carrick-files a_file_is_kept::many::two_first_names_in_a_layer" says "its last name has gone, and it gets one more"];
    /// A file of a container's root gets its first name, and the root doesn't say that it has a file more.
    AFirstNameInALayerIsNoFile => ["carrick-ladder layer::nameless::a_new_file_without_a_name_may_get_one" says "how many files there are"];
    /// Whether a file may get its first name is asked in a hold before the one that gives it. In between it may have had one that has gone again.
    TheFirstNameIsAskedForInAnotherHold => ["carrick-files trees::many::two_first_names_at_once" says "its last name has gone, and it gets one more"];
    /// Nobody pays for where a link leads, and that may be as much as a page.
    AWayCountsNothing => ["carrick-ladder memory::a_link_leads_somewhere" says "whose memory a link's way is"];
    /// Nobody asks how many files a tree may have.
    ATreeHasNoLimit => ["carrick-ladder memory::a_tree_has_no_more_files_than_it_may" says "a full tree takes one more"];
    /// `statfs` says that a whole limit is free, also if the machine hasn't as much.
    ALimitIsAlwaysFree => ["carrick-ladder memory::a_limit_is_no_more_than_there_is" says "a limit behind all memory"];
    /// A full tree doesn't open what is in it, if somebody would have made it otherwise.
    WhatIsThereNeedsRoomToo => ["carrick-ladder memory::a_tree_has_no_more_files_than_it_may" says "what is there can still be opened"];
    /// The tree says that a folder isn't empty, and the personality is never asked. It may have another answer.
    AFullFolderIsNotLookedAt => ["carrick-ladder memory::a_look_comes_before_the_folder_is_full" says "a look sees that it's full"];
    /// A program stands in a folder that somebody has removed. It can't go up any more.
    ARemovedFolderForgetsWhereItWas => ["carrick-ladder memory::names_come_and_go" says "where it was"];
    /// The folder above the one where a program stands has been removed too, and now it can't go up. On Linux it can.
    TheWayUpEndsAtTheNextGap => ["carrick-ladder memory::names_come_and_go" says "the way up from one that was in one that has gone too"];
    /// Removed folders that keep each other all end at once, as the last one goes. However many there are, nobody else gets the CPU.
    TheWayUpEndsAtOnce => ["carrick-ladder memory::a_long_way_up_ends_in_parts" says "the way up ends in one go"];
    /// All files in memory have as much as they may, and somebody still makes one more.
    ANewNameNeedsNoRoom => ["carrick-ladder memory::names_take_room_as_pages_do" says "there is always room for one more"];
    /// The same for a longer name. Each rename takes a little more, and nobody ever says no.
    ALongerNameNeedsNoRoom => ["carrick-ladder memory::names_take_room_as_pages_do" says "there is always room for a longer name"];
    /// A name's own bytes count for nobody. A rename to a long one takes memory that nobody pays for.
    ANameCountsNothing => ["carrick-ladder memory::every_byte_is_counted" says "a longer name after a rename"];
    /// The record of a folder, with its two maps, counts for nobody.
    AFolderIsNoMoreThanAFile => ["carrick-ladder memory::every_byte_is_counted" says "a folder takes more than a file"];
    /// A name goes, and neither its folder nor its file has another time after that.
    ARemoveSetsNoTimes => ["carrick-ladder memory::a_change_of_a_name_sets_the_times" says "a file has gone"];
    /// The same for a rename.
    ARenameSetsNoTimes => ["carrick-ladder memory::a_change_of_a_name_sets_the_times" says "a rename over a file"];
    /// A folder needs a turn to move, and its personality is asked before that and again with it.
    ATurnIsLookedAtToo => ["carrick-ladder memory::a_look_comes_once" says "how often a personality is asked"];
    /// The look says whose a new file is, and it stays what it was to be before. So in a folder that gives its group nothing has it.
    ALookDecidesForNobody => ["carrick-ladder memory::a_look_knows_what_is_made" says "whose the look made it"];
    /// A file has two names, and a look at one of them shows the other one.
    ALookShowsAnotherNameOfTheFile => ["carrick-ladder memory::a_look_shows_the_name_of_its_entry" says "the name of this entry"];
    /// Somebody makes a file, and the look hears the number of the entry that came before this one.
    ALookHearsTheEntryBefore => ["carrick-ladder memory::a_look_knows_what_is_made" says "what the look heard"];
    /// Something is removed at a drain point, and the look sees the other personality's bytes.
    ALateRemoveAsksTheOther => ["carrick-ladder memory::what_goes_later_is_looked_at_for_its_own" says "whose bytes a late look sees"];
    /// Somebody asks about an open file whose name has gone, and hears that there is none.
    AskingNeedsAName => ["carrick-ladder memory::an_open_file_without_a_name" says "its name has gone, and it's open"];
    /// An open file has lost its name, and a look still sees the entry by which it was opened.
    AnOldEntryIsShown => ["carrick-ladder memory::an_open_file_without_a_name" says "no entry is left"];
    /// In a tree where `a` and `A` are one name, each has a hash of its own. So two programs make both.
    AHashSeesHowANameIsWritten => ["carrick-ladder memory::letters_that_are_the_same" says "one name in other letters is two"];
    /// The same, with one hash, and then the bytes are compared.
    ALookSeesHowANameIsWritten => ["carrick-ladder memory::letters_that_are_the_same" says "one name in other letters is two"];
    /// A file is to be called `A` and no longer `a`. That is its own name, so nothing happens.
    OtherLettersAreNothingNew => ["carrick-ladder memory::letters_that_are_the_same" says "its own name isn't taken"];
    /// A tree finds names in any letters, and says that it finds only the exact one. So somebody goes through each list for nothing.
    ATreeHidesThatItKnowsLetters => ["carrick-ladder memory::a_tree_says_which_names_it_finds" says "what it says, and what it does"];
    /// A file takes the name of another one in other letters, and a list still shows the old ones.
    AReplacedNameKeepsItsLetters => ["carrick-ladder memory::letters_that_are_the_same" says "a replaced name has the new letters"];
    /// A folder has moved, and the way up from it is still the old one.
    AFolderIsStillWhereItWas => ["carrick-ladder memory::a_rename_takes_all_along" says "where it is now"];
    /// Two personalities have one place for the owner's bytes of a file.
    BothHaveTheSameBytes => ["carrick-ladder memory::a_file_keeps_what_each_personality_says" says "that is the other one's"];
    /// A mark may be any number, so programs see a negative one, and a tree over another has no bit left.
    AMarkTakesAllBits => ["carrick-ladder a_mark_has_two_bits_to_spare" says "nobody can have got it"];
    /// A change of attributes is made from a look in a hold of its own. What somebody else has changed meanwhile is lost.
    AChangeIsMadeFromAnEarlierLook => ["carrick-ladder shelf::two_who_change_other_parts_lose_nothing" says "both are there"];
    /// Two names of one file are two files, so nobody knows that they are the same.
    EachNameIsAFile => ["carrick-ladder shelf::two_names_of_a_file_are_two_entries" says "it's one file"];
    /// A new name goes into the file that gets it, and not into the folder that was asked for.
    AFileIsItsOwnFolder => ["carrick-ladder shelf::two_names_of_a_file_are_two_entries" says "NoFolder"];
    /// Whoever looks something up in a container's root leaves a record of it there, and nobody takes it away again.
    ALookUpLeavesARecord => ["carrick-ladder layer::a_look_up_leaves_nothing" says "a look-up leaves something behind"];
    /// A file of an image has two names, and they are one entry. Whoever removes one of them removes both.
    AnEntryHasItsFilesNumber => ["carrick-ladder an_image_answers_whoever_lies_over_it" says "two names are two entries"];
    /// Two containers have one image, and a program takes their files for the same ones.
    ALayerHasItsImagesNumber => ["carrick-ladder layer::what_is_kept_is_what_was_looked_up" says "a container has a tree of its own"];
    /// A container's root lies over a tree that somebody can change, and what the layer has read there is no longer right.
    ALayerLiesOverAnything => ["carrick-ladder layer::a_layer_lies_over_what_nobody_changes" says "somebody can change what is below"];
    /// A program reads a file of its container's root, and nobody tells the host before that what it will read.
    ALayerTellsTheHostNothing => ["carrick-ladder objects::soon::a_file_under_a_layer_is_wanted_too" says "a layer says what its image says"];
    /// A container opens files for ever, and none of that memory is its own.
    AnOpenFileCountsForNobody => ["carrick-ladder layer::an_open_file_counts_and_keeps_its_layer" says "200 opens count"];
    /// An open file counts, and its record doesn't.
    ARecordCountsForNobody => ["carrick-ladder layer::an_open_file_counts_and_keeps_its_layer" says "200 opens count"];
    /// New files and folders of a container count with their names' own bytes, and with nothing that the layer has of them.
    ANameCountsForNobody => ["carrick-ladder layer::each_record_counts_for_the_container" says "256 new files count"];
    /// The same, and only for what a folder has beside a file.
    AFoldersRecordCountsForNobody => ["carrick-ladder layer::each_record_counts_for_the_container" says "256 new folders count"];
    /// The same for a file of the image that has gone.
    WhatHasGoneCountsForNobody => ["carrick-ladder layer::each_record_counts_for_the_container" says "256 names that have gone count"];
    /// Somebody opens a file and may want to remove it at a drain point. What that will need counts for nobody.
    ALaterRemovalCountsForNobody => ["carrick-ladder layer::each_record_counts_for_the_container" says "256 removals for later count"];
    /// A file loses one of its two names, and there is one file less.
    ALostNameIsALostFile => ["carrick-ladder layer::a_file_loses_one_of_two_names" says "the file is still there"];
    /// Somebody has a file open, and its name has gone. Then its folder goes, and by its entry the name is there again.
    AnEntryOutlivesItsFolder => [
        "carrick-ladder layer::an_entry_goes_before_its_folder" says "its entry is there again",
        "carrick-files a_folder_over_another::many::an_open_file_is_removed_beside_its_folder" says "a name goes twice, because its folder has gone",
        "carrick-files a_folder_over_another::ships::an_open_file_is_removed_beside_its_folder" says "a name goes twice, because its folder has gone"];
    /// The second personality makes a file, and the first one finds its owner there.
    TheSecondsOwnerIsTheFirsts => ["carrick-ladder layer::each_personality_has_its_own_owner" says "whose owner it is"];
    /// The end of a layer leaves the places of all its entries to its very last step.
    TheEndForgetsThePlaces => ["carrick-ladder layer::a_folder_with_many_gone_names_ends_in_parts" says "each entry has gone with its name"];
    /// Somebody writes to one file of a container, and so no other file there can be run.
    AllFilesHaveOneRecord => ["carrick-ladder layer::each_file_has_its_own_note" says "another file has the note"];
    /// Somebody looks at a file that they have open, and doesn't see what is noted there.
    AnOpenFileShowsNoNotes => ["carrick-ladder layer::each_file_has_its_own_note" says "whoever has it open sees the note"];
    /// Somebody asks for what they have open once more, and gets only its number. They take the file for theirs, and it goes with the first one.
    AnOpenFileComesBackAsANumber => ["carrick-ladder layer::each_file_has_its_own_note" says "who asked once more keeps it too"];
    /// A personality decides by the folder who may take a name away, and a look shows none.
    ALookSeesNoFolder => ["carrick-ladder layer::a_look_sees_the_folder" says "the folder that a look sees"];
    /// Somebody looks at a file that is as the image has it, and isn't told what it's called.
    ALookSeesNoNameOfTheImage => ["carrick-ladder layer::a_look_shows_the_name_of_its_entry" says "the name of this entry"];
    /// The same, and it is the folder of another tree.
    ALookSeesTheImagesFolder => ["carrick-ladder layer::a_look_sees_the_folder" says "the folder that a look sees"];
    /// Somebody opens a name that isn't there, and hears that nobody can write.
    AMissingNameIsReadOnly => ["carrick-ladder layer::a_look_sees_the_folder" says "nobody has that name"];
    /// Somebody asks a layer what an open file is called, and it only knows that of folders.
    AnOpenFileInALayerHasNoName => ["carrick-ladder layer::an_open_file_knows_its_name" says "a file knows what it's called"];
    /// The look at a new name in a layer says whose it is, and the layer keeps what was to be before.
    ALookOverALayerDecidesForNobody => ["carrick-ladder layer::a_look_decides_over_a_name" says "whose the look made it"];
    /// The last user says that they go, and takes the record out in the next hold. Meanwhile somebody else has opened the file.
    TheLastUserTakesTwoHolds => [
        "carrick-files a_file_is_kept::many::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record",
        "carrick-files a_file_is_kept::ships::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record",
        "carrick-files a_file_is_kept::many::a_refused_one_beside_a_last_user" says "nobody finds its record",
        "carrick-files a_file_is_kept::ships::a_refused_one_beside_a_last_user" says "nobody finds its record"];
    /// Whoever opens a file puts its record in, and counts as its user in the next hold. Meanwhile the last user goes, and takes it out.
    TheUserCountsInALaterHold => [
        "carrick-files a_file_is_kept::many::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record",
        "carrick-files a_file_is_kept::ships::a_last_user_beside_the_next_one" says "somebody keeps it, and nobody finds its record"];
    /// Whoever starts a program looks whether somebody writes to it, and says in the next hold that it runs.
    TheNoteComesInALaterHold => [
        "carrick-files a_file_is_kept::many::it_runs_or_it_is_written" says "it runs, and somebody writes to it",
        "carrick-files a_file_is_kept::ships::it_runs_or_it_is_written" says "it runs, and somebody writes to it"];
    /// A file of the image goes, and only its folder says so. Whoever has looked it up before finds what the image has.
    OnlyTheNameIsGone => [
        "carrick-files a_file_is_kept::many::a_look_up_beside_a_write_and_a_remove" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::ships::a_look_up_beside_a_write_and_a_remove" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::many::somebody_waits_and_its_name_goes" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::ships::somebody_waits_and_its_name_goes" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::many::a_look_up_beside_a_remove" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::ships::a_look_up_beside_a_remove" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::many::a_name_goes_and_comes_again" says "it has gone, and somebody finds it",
        "carrick-files a_file_is_kept::ships::a_name_goes_and_comes_again" says "it has gone, and somebody finds it"];
    /// A file without a name is opened anew, because somebody still has it.
    ANamelessFileIsFound => [
        "carrick-files a_file_is_kept::many::nobody_finds_a_kept_file_without_a_name" says "it has no name any more, and somebody finds it",
        "carrick-files a_file_is_kept::ships::nobody_finds_a_kept_file_without_a_name" says "it has no name any more, and somebody finds it"];
    /// Somebody looks whether a folder is empty, and it goes in the next hold. Meanwhile somebody has made a file in it.
    ItWasEmptyBefore => [
        "carrick-files a_folder_over_another::many::a_folder_goes_beside_a_make" says "a folder goes, and somebody has put a name into it",
        "carrick-files a_folder_over_another::ships::a_folder_goes_beside_a_make" says "a folder goes, and somebody has put a name into it"];
    /// A folder of the image has gone, and still takes a name. The image has it, so it seems to be there.
    AGoneFolderTakesAName => [
        "carrick-files a_folder_over_another::many::a_folder_goes_beside_a_make" says "a folder has gone, and has a name in it",
        "carrick-files a_folder_over_another::ships::a_folder_goes_beside_a_make" says "a folder has gone, and has a name in it"];
    /// A program works in a folder that was removed, and can still make files there.
    AKeptFolderTakesAName => [
        "carrick-files a_folder_over_another::many::somebody_has_a_folder_that_goes" says "a folder that has gone takes a name, because somebody has it",
        "carrick-files a_folder_over_another::ships::somebody_has_a_folder_that_goes" says "a folder that has gone takes a name, because somebody has it",
        "carrick-files a_folder_over_another::many::somebody_works_in_a_folder_that_goes" says "a folder that has gone takes a name, because somebody has it",
        "carrick-files a_folder_over_another::ships::somebody_works_in_a_folder_that_goes" says "a folder that has gone takes a name, because somebody has it"];
    /// A folder of the image has gone, and somebody removes one of the image's files in it, which has gone too.
    ARemoveDoesntAskTheFolder => [
        "carrick-files a_folder_over_another::many::nobody_looks_into_a_folder_that_has_gone" says "somebody removes a name in a folder that has gone",
        "carrick-files a_folder_over_another::ships::nobody_looks_into_a_folder_that_has_gone" says "somebody removes a name in a folder that has gone"];
    /// A folder of the image counts as empty, and all that the image has in it goes too.
    NobodyCountsWhatTheImageHas => [
        "carrick-files a_folder_over_another::many::a_folder_that_only_the_image_fills" says "a folder goes with what the image has in it",
        "carrick-files a_folder_over_another::ships::a_folder_that_only_the_image_fills" says "a folder goes with what the image has in it"];
    /// Whoever has looked up a folder before it was removed still finds the image's files in it.
    AGoneFolderIsLookedInto => [
        "carrick-files a_folder_over_another::many::nobody_looks_into_a_folder_that_has_gone" says "somebody finds what the image has in a folder that has gone",
        "carrick-files a_folder_over_another::ships::nobody_looks_into_a_folder_that_has_gone" says "somebody finds what the image has in a folder that has gone"];
    /// A folder of the image goes and is made again, and has the number that it had.
    AFolderMadeAgainIsTheOldOne => [
        "carrick-files a_folder_over_another::many::a_folder_is_made_again" says "what the image had is there again",
        "carrick-files a_folder_over_another::ships::a_folder_is_made_again" says "what the image had is there again"];
    /// A name that was gone is made again, and is in the list where the image has it. Whoever has got its file by the old name already gets it again.
    ANameThatWasGoneGetsItsOldPlace => [
        "carrick-files a_folder_over_another::many::a_list_beside_a_name_that_was_gone" says "a file comes by its old name and its new one",
        "carrick-files a_folder_over_another::ships::a_list_beside_a_name_that_was_gone" says "a file comes by its old name and its new one",
        "carrick-files a_folder_over_another::many::a_list_beside_a_name_that_is_made_again" says "a name that came later is before the last mark",
        "carrick-files a_folder_over_another::ships::a_list_beside_a_name_that_is_made_again" says "a name that came later is before the last mark"];
    /// A program that lists a folder and renames each file it gets is never done.
    AListOverAnImageHasNoEnd => [
        "carrick-files a_folder_over_another::many::a_list_that_renames_what_it_gets" says "a list has a name that it has given itself",
        "carrick-files a_folder_over_another::ships::a_list_that_renames_what_it_gets" says "a list has a name that it has given itself",
        "carrick-files a_folder_over_another::many::a_list_beside_a_name_that_is_made_again" says "a name that came later is before the last mark",
        "carrick-files a_folder_over_another::ships::a_list_beside_a_name_that_is_made_again" says "a name that came later is before the last mark"];
    /// Somebody goes on with a list of a folder that has gone, and gets the image's names.
    AListDoesntAskTheFolder => [
        "carrick-files a_folder_over_another::many::nobody_looks_into_a_folder_that_has_gone" says "somebody lists a folder that has gone",
        "carrick-files a_folder_over_another::ships::nobody_looks_into_a_folder_that_has_gone" says "somebody lists a folder that has gone"];
    /// A folder of the image has gone and nobody has it, and somebody still goes up out of it.
    TheWayUpDoesntAskTheFolder => [
        "carrick-files a_folder_over_another::many::nobody_looks_into_a_folder_that_has_gone" says "somebody goes up out of a folder that has gone",
        "carrick-files a_folder_over_another::ships::nobody_looks_into_a_folder_that_has_gone" says "somebody goes up out of a folder that has gone"];
    /// A program works in a folder that moves and is removed, and `..` leads to where the image had it.
    AKeptFolderForgetsItsPlace => [
        "carrick-files a_folder_over_another::many::somebody_has_a_folder_that_goes" says "`..` leads to where the folder was last",
        "carrick-files a_folder_over_another::ships::somebody_has_a_folder_that_goes" says "`..` leads to where the folder was last",
        "carrick-files a_folder_over_another::many::somebody_works_in_a_folder_that_goes" says "whoever has gone keeps the folder above",
        "carrick-files a_folder_over_another::ships::somebody_works_in_a_folder_that_goes" says "whoever has gone keeps the folder above"];
    /// Somebody lists a folder in which very many names of the image have gone. They are killed, and go on to the end.
    AListOverGoneNamesIsDeaf => ["carrick-ladder layer::a_list_over_gone_names_hears_a_kill" says "a list goes on after a kill"];
    /// A folder had very many names of the image, and all of them have gone. Now it goes too, and nobody else gets the CPU until the last of them is out.
    AGoneFolderEndsInOneStep => ["carrick-ladder layer::a_folder_with_many_gone_names_ends_in_parts" says "it ends in one go"];
    // From here on they are in the sketches of a container's root: `tests/model/layers.rs`, and `a_first_write.rs` beside it.
    /// Somebody opens a pipe that has a name, and waits. Then its rights change, or its name, and whoever comes finds another record.
    AChangeMakesAnotherRecord => [
        "carrick-files a_file_is_kept::many::somebody_waits_and_its_rights_change" says "who waits and who comes have two records",
        "carrick-files a_file_is_kept::ships::somebody_waits_and_its_rights_change" says "who waits and who comes have two records",
        "carrick-files a_file_is_kept::many::somebody_waits_and_it_gets_another_name" says "who waits and who comes have two records",
        "carrick-files a_file_is_kept::ships::somebody_waits_and_it_gets_another_name" says "who waits and who comes have two records"];
    /// Whoever writes to a file of the image doesn't say that it has changed. It goes with its last user.
    AWriterSaysNothing => [
        "carrick-files a_file_is_kept::many::a_write_beside_a_last_user" says "what was written is lost",
        "carrick-files a_file_is_kept::ships::a_write_beside_a_last_user" says "what was written is lost"];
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
    /// The last one who has a changed file open closes it, and it is as in the image again.
    TheLastUserTakesTheBytesAlong => [
        "carrick-files a_first_write::many::two_first_writers" says "one of the two is lost",
        "carrick-files a_first_write::ships::two_first_writers" says "one of the two is lost",
        "carrick-files a_first_write::many::a_cut_by_a_path" says "what was cut off is there again",
        "carrick-files a_first_write::ships::a_cut_by_a_path" says "what was cut off is there again"];
    /// Whoever copies is killed or can't go on, and the half copy stays with its room.
    AKilledCopyKeepsItsRoom => [
        "carrick-files a_first_write::many::whoever_copies_is_killed" says "how much room there is",
        "carrick-files a_first_write::ships::whoever_copies_is_killed" says "how much room there is",
        "carrick-files a_first_write::many::whoever_copies_fails" says "how much room there is",
        "carrick-files a_first_write::ships::whoever_copies_fails" says "how much room there is"];
    /// A copy takes no room.
    ACopyIsntCounted => [
        "carrick-files a_first_write::many::no_room_for_the_copy" says "there is no room",
        "carrick-files a_first_write::ships::no_room_for_the_copy" says "there is no room"];
    /// Nobody copies, and a write goes to the image.
    AWriteGoesIntoTheImage => [
        "carrick-files a_first_write::many::a_mapping_agrees_with_every_later_write" says "a mapping of the image has changed",
        "carrick-files a_first_write::ships::a_mapping_agrees_with_every_later_write" says "a mapping of the image has changed"];
    /// A file gets a name in a folder that was removed just now, and nobody ever finds it again.
    ARenameDoesntAskTheTarget => [
        "carrick-files a_folder_over_another::many::a_rename_into_a_folder_that_goes" says "a file moves into a folder that has gone",
        "carrick-files a_folder_over_another::ships::a_rename_into_a_folder_that_goes" says "a file moves into a folder that has gone"];
    /// A folder gets the name of one that has files in it, and they are lost.
    AFullFolderIsReplaced => [
        "carrick-files a_folder_over_another::many::a_rename_over_a_folder_that_gets_a_name" says "a folder goes, and a name in it is lost",
        "carrick-files a_folder_over_another::ships::a_rename_over_a_folder_that_gets_a_name" says "a folder goes, and a name in it is lost"];
    /// Somebody asks for a file and mayn't have it, and its record stays for ever.
    ARefusedOneLeavesItsRecord => [
        "carrick-files a_file_is_kept::many::somebody_who_may_not_beside_a_last_user" says "nobody has the file, and its record is there",
        "carrick-files a_file_is_kept::ships::somebody_who_may_not_beside_a_last_user" says "nobody has the file, and its record is there"];
    /// A file of the image gives its name to another one. Whoever looked it up before still opens it.
    AReplacedFileStays => [
        "carrick-files a_file_is_kept::many::a_look_up_beside_a_rename_over_it" says "it was replaced, and somebody finds it",
        "carrick-files a_file_is_kept::ships::a_look_up_beside_a_rename_over_it" says "it was replaced, and somebody finds it"];
    /// Somebody has written to a program, and nobody can ever start it again.
    AWritersNoteStays => [
        "carrick-files a_file_is_kept::many::a_writer_goes_and_it_runs" says "nobody writes to it any more, and it can't run",
        "carrick-files a_file_is_kept::ships::a_writer_goes_and_it_runs" says "nobody writes to it any more, and it can't run"];
    /// A cut asks whether it may before it has its turn, and then once more.
    ACutLooksBeforeItsTurn => [
        "carrick-files a_first_write::many::two_cuts" says "how often a look runs",
        "carrick-files a_first_write::ships::two_cuts" says "how often a look runs"];
    /// A read goes from the image's bytes to the file's own between two pages.
    AReaderLooksForEachPage => [
        "carrick-files a_first_write::many::a_reader_beside_a_cut" says "a reader gets half of a file",
        "carrick-files a_first_write::ships::a_reader_beside_a_cut" says "a reader gets half of a file"];
    /// Somebody asks for a file and mayn't have it. Its record goes, and somebody else has that file open.
    ARefusedOneTakesTheRecordAlong => [
        "carrick-files a_file_is_kept::many::somebody_who_may_not_beside_a_last_user" says "somebody keeps it, and nobody finds its record",
        "carrick-files a_file_is_kept::ships::somebody_who_may_not_beside_a_last_user" says "somebody keeps it, and nobody finds its record"];
    /// A file has bytes of its own, and two cut it. The second one asks how long it is before the first one is done.
    ALaterCutLooksBeforeItsTurn => [
        "carrick-files a_first_write::many::two_cuts_after_a_write" says "what the looks saw",
        "carrick-files a_first_write::ships::two_cuts_after_a_write" says "what the looks saw"];
    /// Whoever opens a file of the image for writing gets no bytes of its own, and hears that later.
    AnOpenForWritingDoesntCopy => [
        "carrick-files a_first_write::many::two_first_writers" says "whoever may write has no bytes to write to",
        "carrick-files a_first_write::ships::two_first_writers" says "whoever may write has no bytes to write to",
        "carrick-ladder layer::first_open::an_open_for_writing_copies_once" says "an open changes the file"];
    /// A mapping only ever asks the image, though the file has bytes of its own.
    AMappingTakesTheImagesPages => [
        "carrick-files a_first_write::many::a_mapping_agrees_with_every_later_write" says "what is in the writer's mapping",
        "carrick-files a_first_write::ships::a_mapping_agrees_with_every_later_write" says "what is in the writer's mapping",
        "carrick-files a_first_write::many::a_mapping_beside_a_first_open" says "a mapping misses what is written",
        "carrick-files a_first_write::ships::a_mapping_beside_a_first_open" says "a mapping misses what is written",
        "carrick-ladder layer::first_open::a_mapping_agrees_with_whoever_writes" says "what the mapping has"];
    /// The hold that puts the copy in also writes what somebody had read before the copy.
    TheCopyBringsBackWhatWas => [
        "carrick-files a_first_write::many::a_name_goes_in_the_middle_of_a_copy" says "a name is there again",
        "carrick-files a_first_write::ships::a_name_goes_in_the_middle_of_a_copy" says "a name is there again",
        "carrick-files a_first_write::many::another_name_goes_in_the_middle_of_a_copy" says "a name is there again",
        "carrick-files a_first_write::ships::another_name_goes_in_the_middle_of_a_copy" says "a name is there again",
        "carrick-files a_first_write::many::its_rights_change_in_the_middle_of_a_copy" says "the rights are what they were before",
        "carrick-files a_first_write::ships::its_rights_change_in_the_middle_of_a_copy" says "the rights are what they were before"];
    /// The look at a cut refuses after the copy, and nobody gives the room back.
    ARefusedCutKeepsItsRoom => [
        "carrick-files a_first_write::many::a_look_refuses_after_the_copy" says "how much room there is",
        "carrick-files a_first_write::ships::a_look_refuses_after_the_copy" says "how much room there is"];
    /// Whoever copies a file gives the turn back first, and puts the bytes in then. In between somebody else gets a new turn and copies it too.
    TheTurnGoesBeforeTheBytes => [
        "carrick-files a_first_write::many::two_first_writers" says "one of the two is lost",
        "carrick-files a_first_write::ships::two_first_writers" says "one of the two is lost"];
    /// Whether a file had changed before is asked before the copy. Somebody takes one of its names away meanwhile.
    AChangeDuringTheCopyIsMissed => [
        "carrick-files a_first_write::many::another_name_goes_in_the_middle_of_a_copy" says "an open changes a file that has changed",
        "carrick-files a_first_write::ships::another_name_goes_in_the_middle_of_a_copy" says "an open changes a file that has changed",
        "carrick-files a_first_write::ships::another_name_comes_in_the_middle_of_a_copy" says "an open changes a file that has changed",
        "carrick-files a_first_write::many::another_name_comes_in_the_middle_of_a_copy" says "an open changes a file that has changed",
        "carrick-files a_first_write::many::its_rights_change_in_the_middle_of_a_copy" says "when it has changed",
        "carrick-files a_first_write::ships::its_rights_change_in_the_middle_of_a_copy" says "when it has changed"];
    /// A personality refuses a change of rights, and the layer takes the file for a changed one.
    ARefusedChangeLeavesARecord => ["carrick-ladder layer::rights::a_refused_change_is_none" says "nothing had changed it"];
    /// One personality gives a file of the image another owner, and the other one finds that there.
    AChangeIsForBothPersonalities => ["carrick-ladder layer::rights::a_change_is_for_one_personality" says "the other one's"];
    /// Many want to write to files for the first time, and nobody pays for their turns.
    ATurnCountsForNobody => ["carrick-ladder layer::first_open::a_copy_counts_for_the_container" says "a turn counts"];
    /// A container writes to the files of its image, and the pages are the machine's.
    ALayersBytesCountForNobody => ["carrick-ladder layer::first_open::a_copy_counts_for_the_container" says "the copy counts"];
    /// Somebody cuts a file to a few bytes, and all of it is copied first.
    ACutCopiesAll => ["carrick-ladder layer::first_open::a_cut_copies_what_stays" says "a cut needs room for what stays"];
    /// The room ends in the middle of a copy, and what is there by then is the file.
    AShortCopyIsACopy => ["carrick-ladder layer::first_open::a_copy_that_fails_changes_nothing" says "there is no room"];
    /// Somebody takes away one of a file's names and then cuts the file by another one. Its time of writing stays the image's.
    ACutOfAChangedFileHasNoTime => ["carrick-ladder layer::first_open::a_cut_copies_what_stays" says "when it was cut"];
    /// A program maps a file that the container has written, and a personality that asks hears that nobody has.
    NobodyMapsALayersFile => ["carrick-ladder bytes::a_look_says_whether_it_is_mapped" says "what a look sees"];
    /// A program in a container writes to a file through a mapping, and `make` takes the file for an old one.
    AMappingLeavesALayersTimes => ["carrick-ladder bytes::a_write_through_a_mapping_has_a_time" says "the first write to a page"];
    /// A container's program sets a file's times by hand, and a write through a mapping from before that comes back at the next look.
    ATimeByHandInALayerForgetsTheTouch => ["carrick-ladder bytes::a_write_through_a_mapping_has_a_time" says "the one that was set last"];
    /// A container writes many files, and `df` shows none of it.
    ALayersSizeIsItsImages => ["carrick-ladder layer::first_open::a_copy_counts_for_the_container" says "how much is in it"];
    /// A damaged image has less of a file than it says, and a program gets zeros for the rest.
    AFileThatIsTooShortEndsInZeros => ["carrick-ladder layer::first_open::a_copy_says_why_it_failed" says "half a copy"];
    /// Somebody opens a file and changes it by that, and the look hears of no entry, as if its name had gone.
    AChangeHearsOfNoEntry => ["carrick-ladder layer::rights::what_has_no_name_can_change" says "the entry by which it's open"];
    /// A damaged image has half a page less of a file than it says, and a program hears that there is no room.
    HalfAPageIsAPage => ["carrick-ladder layer::first_open::a_copy_says_why_it_failed" says "why there is no copy, 2048 bytes on"];
    /// The tree below can't read a page, and a program gets zeros for it.
    ACopyLosesAReadError => ["carrick-ladder layer::first_open::a_copy_says_why_it_failed" says "half a copy"];
    /// Whoever copies is killed, and hears that the disk is full.
    AKillInACopyIsNoRoom => ["carrick-ladder layer::first_open::a_kill_ends_a_copy" says "why there is no copy"];
    /// Somebody gives a name to a file in a folder that has gone. The file has gone too, and is there again.
    ARenameDoesntAskTheSource => [
        "carrick-files a_folder_over_another::many::nobody_moves_out_of_a_folder_that_has_gone" says "it has a name",
        "carrick-files a_folder_over_another::ships::nobody_moves_out_of_a_folder_that_has_gone" says "it has a name"];
    /// Somebody asks for a file and mayn't have it. Nobody has it open, and what was written to it goes.
    ARefusedOneTakesWhatWasWritten => [
        "carrick-files a_file_is_kept::many::somebody_who_may_not_beside_a_writer" says "who may not have it takes along what was written",
        "carrick-files a_file_is_kept::ships::somebody_who_may_not_beside_a_writer" says "who may not have it takes along what was written"];
    /// A folder gets the name of one in which only the image has files. They are lost.
    ARenameCountsOnlyTheLayersNames => [
        "carrick-files a_folder_over_another::many::a_rename_over_a_folder_that_only_the_image_fills" says "a folder is replaced with what the image has in it",
        "carrick-files a_folder_over_another::ships::a_rename_over_a_folder_that_only_the_image_fills" says "a folder is replaced with what the image has in it"];
    /// A walk in a container's root finds a name, and keeps the file a moment later. A program that opens a file with `O_CREAT` hears that there is none, because
    /// another one has removed it in between.
    AFoundFileIsKeptInALaterHold => [
        "carrick-files a_file_is_kept::many::an_open_or_make_beside_a_remove" says "a name was found, and its file can't be opened",
        "carrick-files a_file_is_kept::ships::an_open_or_make_beside_a_remove" says "a name was found, and its file can't be opened"];
    /// Nobody keeps what a walk finds. Somebody removes it before the next step, and the program hears ESRCH: no such process.
    AWalkFindsOnlyANumber => ["carrick-ladder layer::what_was_found_can_be_opened" says "was found, and nobody can ask about it"];
}
