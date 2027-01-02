//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A page of a file in memory goes, and the tree and the machine never hear that there is room again.
    APageKeepsItsRoom => ["carrick-ladder rows::a_full_tree_says_how_much_is_in" says "room again after"];
    /// Each tree of files may have seven eighths of the machine's memory, and not all of them together.
    EachTreeHasAllForItself => ["carrick-ladder rows::all_files_leave_some_memory" says "two trees without a limit take"];
    /// The names and records of trees in memory take memory, and no limit for all files knows of them.
    NamesTakeNoRoom => ["carrick-ladder memory::names_take_room_as_pages_do" says "200 files take room"];
    /// A file in memory takes frames, and its container doesn't hear of them.
    AFilesPageIsntCounted => ["carrick-ladder rows::a_file_does_what_bytes_do" says "what its container holds"];
    /// A file gets shorter and then longer, and the old bytes are there again.
    TheOldRestShowsAgain => ["carrick-ladder rows::a_longer_file_shows_zeros" says "an old byte is there again"];
    /// A read gives what is behind the end of a file, as far as its page goes.
    ReadGoesToTheEndOfThePage => ["carrick-ladder rows::a_file_does_what_bytes_do" says "how long it is"];
    /// A file gets shorter and keeps the pages behind its end.
    ACutKeepsItsPages => ["carrick-ladder rows::a_file_does_what_bytes_do" says "how many pages it has"];
    /// A file gets shorter, and programs that have it mapped still see what was behind its end.
    ACutVisitsNobody => ["carrick-ladder rows::a_cut_takes_pages_from_programs" says "what it finds behind the end"];
    /// A program has a file mapped twice, close together, and a cut finds only the first place.
    ACutSeesOneMappingInABlock => ["carrick-ladder rows::a_cut_takes_pages_from_programs" says "what it finds behind the end"];
    /// A cut looks at so many mappings of a program as go in one hold, and never at the others.
    ACutLooksOnce => ["carrick-ladder rows::a_cut_finds_a_file_behind_many_others" says "what a cut leaves behind many mappings"];
    /// It goes on behind the mapping at which it stopped, and has never looked at that one.
    ACutLeavesOneOut => ["carrick-ladder rows::a_cut_finds_a_file_behind_many_others" says "what a cut leaves behind many mappings"];
    /// The pages of files that a memory has aren't a part of how large it is.
    AFilesPagesArentShared => ["carrick-ladder rows::a_files_pages_count_while_they_are_there" says "how large the memory is"];
    /// The entries of a file's pages go, and the memory still counts as if it had them.
    AFilesPagesCountForever => ["carrick-ladder rows::a_files_pages_count_while_they_are_there" says "how large the memory is"];
    /// The entries of a file's pages go, and a CPU still uses them.
    ACutDoesntFlush => ["carrick-ladder rows::a_cut_beside_another_cpu" says "a page that the file had before"];
    /// A touch gets a page of a file, wherever the file ends.
    ATouchDoesntAskForTheEnd => ["carrick-ladder rows::a_mapping_ends_with_its_file" says "behind the end"];
    /// A write finds no byte to take, and the page that it brought stays behind the end.
    AWriteOfNothingLeavesAPage => ["carrick-ladder rows::a_write_of_nothing_leaves_nothing" says "what it holds"];
    /// The list that came with that page goes too, and the file still takes a place for it.
    AWriteOfNothingKeepsAPlace => ["carrick-ladder rows::a_write_of_nothing_leaves_nothing" says "the places that it takes"];
    /// A touch brings the pages beside it too, wherever the file ends.
    NeighboursComeFromBehindTheEnd => ["carrick-ladder rows::a_touch_where_a_cut_has_been" says "behind the end where the cut has been"];
    /// The last mapping of a file goes, and with it the file, before every CPU has flushed.
    AFileGoesBeforeTheFlush => ["carrick-ladder rows::the_last_mapping_keeps_its_file" says "something of it has come back"];
    /// A program runs bytes of a file that its CPU has never seen as instructions.
    AFilesCodeIsntPublished => ["carrick-ladder objects::a_files_code_runs" says "it runs other code"];
    /// A cut is the last to keep a memory, and that ends while others wait for the file.
    AMemoryEndsInsideOfACut => ["carrick-ladder rows::a_memory_ends_after_the_cut" says "the memory ends inside of the cut"];
    /// Two write at the end of a file. Both look where that is, and only then does one wait for the other.
    TheEndIsFoundBeforeTheTurn => ["carrick-ladder rows::two_at_the_end_lose_nothing" says "the second one goes behind the first"];
    /// A write says that it ended where it began. So whoever goes on from there writes over it.
    AWriteEndsWhereItBegan => ["carrick-ladder rows::two_write_with_one_position" says "a line goes behind the one before"];
    /// A file is written from one that ends before it was to, and the write says that all of it came.
    AShortSourceCountsAsWhole => ["carrick-ladder rows::a_file_is_written_from_a_file" says "how much a copy has"];
    /// A file is longer before the bytes are in, and somebody reads zeros that nobody has written.
    TheLengthComesBeforeTheBytes => ["carrick-ladder rows::bytes_come_before_the_length" says "how long it is while they come"];
    /// Somebody is killed in the middle of a long write, and goes on to its last byte.
    ALongWriteIsDeaf => ["carrick-ladder rows::a_kill_ends_a_long_write" says "pages after a kill"];
    /// The same for a read.
    ALongReadIsDeaf => ["carrick-ladder rows::a_long_read_gives_way_and_ends" says "pages read after a kill"];
    /// Somebody reads a file from one end to the other, and no other thread gets the CPU meanwhile.
    ALongReadKeepsItsCpu => ["carrick-ladder rows::a_long_read_gives_way_and_ends" says "how often it gives way"];
    /// The lists of a file's pages take no place in the machine's room, and a file with many holes takes more than its pages say.
    AListTakesNoRoom => ["carrick-ladder rows::a_list_takes_room_too" says "places for pages and lists"];
    /// A cut gives the file's turn back, and only then do its pages go. Somebody makes the file longer meanwhile.
    ACutEndsItsTurnFirst => ["carrick-ladder rows::a_cut_keeps_the_turn" says "a write goes on beside a cut"];
    /// Somebody waits for a file's turn and hears nothing but a kill.
    AWaitForTheTurnIsDeaf => ["carrick-ladder rows::a_wait_for_the_turn_ends" says "it sleeps, and was called before"];
    /// Somebody writes to a private mapping of a file, and everybody finds that in the file.
    ACopyIsNeverMade => ["carrick-ladder rows::a_private_write_is_a_copy" says "the file has its own bytes"];
    /// A child and its parent share a list with copies of a file, and a cut can't take them out of it.
    AChildSharesCopiesOfAFile => ["carrick-ladder rows::a_cut_takes_copies_too" says "two programs have one list with copies of a file"];
    /// A fork doesn't look at the parent's own mappings.
    AForkPassesOverItsOwn => [
        "carrick-ladder rows::a_fork_looks_at_the_parents_mappings" says "two programs have one list with copies of a file",
        "carrick-ladder objects::random::random_programs" says "two programs have one list with copies of a file"];
    /// Of several mappings in one block it looks at the first one only.
    AForkLooksAtOneMapping => [
        "carrick-ladder rows::a_fork_looks_at_the_parents_mappings" says "two programs have one list with copies of a file"];
    /// There is no memory at once for a child's own list, and the fork fails, though some would come.
    AForksOwnListIsRefused => ["carrick-ladder unused::a_childs_own_list_waits_for_memory" says "a fork was refused, with"];
    /// A file is cut while a program forks, and the child gets copies that the cut has just missed.
    AChildAsksNoFile => ["carrick-ladder rows::a_fork_beside_a_cut_of_copies" says "a copy has come back"];
    /// The same, but the child asks only for what goes in one hold.
    AChildAsksOnce => ["carrick-ladder rows::a_fork_beside_a_cut_of_copies" says "a copy has come back"];
    /// A page of the file comes along with another one, and covers a copy that a child has and hasn't touched.
    ANeighbourHidesACopy => ["carrick-ladder rows::a_childs_copies_stay" says "the child's own byte"];
    /// A cut takes only as many pages as go in one hold, and those behind them stay.
    ACutIsOneHold => ["carrick-ladder rows::a_long_cut_in_a_block_takes_all" says "pages that a long cut leaves"];
    /// A cut gives the room of its pages back first, and only then are their frames on their way.
    RoomGoesBeforeItsPages => ["carrick-ladder rows::a_cut_gives_room_back_last" says "room while the pages go"];
    /// There isn't room for all that a program asks for. It hears so, and a part of it is taken.
    ARefusalKeepsSomeRoom => ["carrick-ladder rows::there_is_room_for_all_or_none" says "what is there after a no"];
    /// A program asks for more pages than the machine has. Its tree counts all of them but one from then on, and nobody has them.
    ATreeGetsOnePlaceBack => ["carrick-ladder rows::a_machine_without_room_takes_none_in_a_tree" says "the tree's room after a no"];
    /// A program writes behind the end of a file that it has mapped, and then `fallocate` makes the file longer. What it wrote is in the file.
    RoomShowsTheOldRest => ["carrick-ladder rows::a_mapping_ends_with_its_file" says "the old rest in a file with more room"];
    /// Room that nobody has written to is no hole. So `cp` copies zeros that take no place.
    KeptRoomIsBytes => ["carrick-ladder rows::a_file_does_what_bytes_do" says "where the next bytes are"];
    /// Bytes are in, and whoever looks for them finds a hole there, and leaves them out of a copy.
    WrittenRoomStaysAHole => ["carrick-ladder rows::a_file_does_what_bytes_do" says "where the next hole is"];
    /// The last page has bytes as far as its middle. The hole begins at its end, where the file has none any more.
    AHoleMayBeBehindTheEnd => ["carrick-ladder rows::a_file_does_what_bytes_do" says "where the next hole is"];
    /// A touch brings an entry for the page beside it too, which is only room. The program writes there, and nobody hears of it.
    ANeighbourMayBeOnlyRoom => ["carrick-ladder rows::a_program_writes_where_only_room_was" says "the room has bytes"];
    /// A program may read a page that it has written to, and writes to it again. It hears that nobody has touched the page.
    ARefusedPageIsNew => ["carrick-ladder cases_that_run_already_f_m" says "faults: not as on Linux"];
    /// A page is there, and it may not be used like that. The program hears that nothing is there.
    EveryFaultIsNothingThere => ["carrick-ladder cases_that_run_already_f_m" says "faults: not as on Linux"];
    /// The list of threads counts a change only as it begins. So two of them look like none, and each second time a list that stands still seems to change.
    AChangeIsCountedOnce => ["carrick-mem live::model::the_first_leaves_and_its_place_is_taken" says "it never was like that"];
    /// The count says that a change is over before the first link has changed.
    AChangeEndsAsItBegins => ["carrick-mem live::model::the_first_leaves_and_its_place_is_taken" says "it never was like that"];
    /// Somebody on another CPU sees the count of the change that is over, and still a link from before.
    TheEvenCountIsRelaxed => ["carrick-mem live::model::the_first_leaves_and_its_place_is_taken" says "it never was like that"];
    /// Somebody sees a new link, and still the count from before the change.
    AComingIsSeenBeforeItsCount => ["carrick-mem live::model::one_comes" says "it never was like that"];
    /// Whoever gets the place of a thread that has left writes there without a fence. Somebody sees that, and still the count from before.
    LeavingOrdersOnlyItself => [
        "carrick-mem live::model::the_first_leaves_and_its_place_is_taken" says "it never was like that",
        "carrick-mem live::model::the_place_is_empty_now" says "it never was like that",
        "carrick-mem live::model::the_place_leads_nowhere" says "it didn't stand still",
        "carrick-mem live::model::the_place_leads_to_itself" says "it didn't stand still"];
    /// A look at all live objects finds one whose last `Ref` has gone, and it ends twice.
    WalkFindsTheDead => ["carrick-ladder a_pool_knows_who_is_live" says "isn't what I have"];
    /// The host names a place where no image can be, and the kernel reads there. That may be another program's memory.
    AnImageLiesAnywhere => ["carrick-ladder an_image_is_in_its_area" says "an image that is in RAM",
        "carrick-ladder a_launch_with_an_image_in_ram_stops_the_kernel" says "passes, and should stop"];
    /// Two files of two images have the same numbers, and a program that compares them takes them for one file.
    AllImagesAreOne => ["carrick-ladder each_image_has_another_number" says "one for each block of 2 MiB"];
    /// A damaged image says that a file is longer than it is, and a program reads what comes after that.
    APieceEndsAnywhere => ["carrick-ladder a_piece_ends_with_its_image" says "the file's bytes"];
    /// A program maps more pages than its file has, and gets those of the next file.
    AFileGoesOnForEver => ["carrick-ladder a_piece_ends_with_its_image" says "page 514 of 514"];
    /// Each use of an image's page is a trip to the host, and not only the first in its stretch.
    EachUseAsksAgain => ["carrick-ladder objects::soon::a_file_that_is_read_twice_is_wanted_once"
        says "its first stretch was named before",
        "carrick-ladder objects::soon::whoever_shares_an_image_finds_what_was_wanted"
        says "the last page of the same stretch"];
    /// The bit isn't set before the host has answered, so another CPU asks for the same pages meanwhile.
    TheBitComesAfterTheAnswer => ["carrick-ladder objects::soon::two_cpus_name_a_stretch_once"
        says "two CPUs, and one stretch"];
    /// The host has said that it brings nothing, and the kernel goes on with a trip for each stretch.
    AskedInVainForEver => ["carrick-ladder objects::soon::a_host_that_brings_nothing_hears_of_it_once"
        says "each page of a long file"];
    /// A read goes over the end of a stretch, and the next one comes page by page.
    ALongReadNamesItsBeginning => ["carrick-ladder objects::soon::a_file_that_is_read_twice_is_wanted_once"
        says "all of a file"];
    /// Whoever walks from object to object goes on after one of another pool, on that one's list.
    WalkFollowsAStranger => ["carrick-ladder control_a_walk_after_a_stranger"
        says "it went on from there"];
    /// A frame that was used before is given out with what somebody wrote there.
    FrameNotZeroed => ["carrick-ladder freed_frames_are_never_read" says "a frame wasn't zeroed"];
    /// Whoever lets go of an object doesn't say what it did there, or the one that ends it doesn't look. The
    /// next two are the same for a frame. x86-64 has no such order to lose, and on arm64 it goes wrong only now
    /// and then.
    ARefGoesInSilence => ["carrick-ladder the_last_ref_sees_what_the_others_did"
        says "Data race detected"] only_on "miri";
    TheLastRefLooksAtNothing => ["carrick-ladder the_last_ref_sees_what_the_others_did"
        says "Data race detected"] only_on "miri";
    AFrameGoesInSilence => [
        "carrick-ladder the_last_count_on_a_frame_sees_what_the_others_did"
            says "Data race detected" only_on "miri",
        "carrick-mem frames::model::holds::two_last_owners_and_a_pocket"
            says "Concurrent read and write accesses"];
    TheLastOnAFrameLooksAtNothing => [
        "carrick-ladder the_last_count_on_a_frame_sees_what_the_others_did"
            says "Data race detected" only_on "miri",
        "carrick-mem frames::model::holds::two_last_owners_and_a_pocket"
            says "Concurrent read and write accesses"];
    /// There is no frame, and some CPU has a few on its list. Whoever wants one doesn't wait for those, and a program is killed.
    NobodyWaitsForMemory => [
        "carrick-ladder a_touch_waits_for_an_unmap" says "no memory, and some was on its way back",
        "carrick-ladder a_touch_waits_for_the_pages_of_a_space"
            says "no memory, and some was on its way back",
        "carrick-ladder a_touch_waits_for_its_own_cpu" says "no memory, and some was on its own list",
        "carrick-ladder a_pipeline_waits_for_the_memory_of_an_old_program"
            says "the second program is killed"];
    /// An object that has frames is on a list, such as a space. Nobody hears of them before it has ended.
    OnlyFramesAreOnTheirWay => ["carrick-ladder a_touch_waits_for_a_space_that_ends"
        says "no memory, and some was on its way back"];
    /// Whoever waits for a new page of the heap waits for all that is on the way back, and then forgets that it may be a piece.
    NobodyLooksForAPieceAgain => ["carrick-ladder a_piece_waits_for_its_own_cpu"
        says "no memory, and a piece was on its own list"];
    /// Whoever can't do without a piece of the heap waits only for a frame. A memory ends for it, and a piece was there.
    APieceEndsNoWait => ["carrick-kernel model::memory::many::a_piece_is_enough_for_whoever_waits"
            says "a memory ends, and a piece was there",
        "carrick-kernel model::pieces::many::a_pocket_has_a_piece_and_no_page"
            says "a memory ends, and a piece was there"];
    /// Somebody has the last frame and cuts it into pieces, and nobody in line hears of that. A memory ends before they are there.
    ACutTellsNobody => ["carrick-kernel model::memory::many::a_page_is_cut_for_two"
        says "a memory ends, and a piece was there"];
    /// A CPU has put a piece back and its list is empty. It says so, but not that the heap has a spare piece now.
    AnEmptyListTellsOfNoPiece => ["carrick-kernel model::memory::many::a_piece_is_enough_for_whoever_waits"
        says "a memory ends, and a piece was there"];
    /// Somebody was faster, and whoever gets in line again still goes by the note of that piece. So it looks at once, and for ever.
    WhoeverGetsInLineGoesByOldNotes => ["carrick-kernel model::memory::many::a_piece_is_enough_for_whoever_waits"
        says "Model exceeded maximum number of branches"];
    /// Two CPUs have something on their lists, and whoever waits goes on after the first one.
    TheFirstToGiveWillDo => ["carrick-ladder a_touch_waits_for_each_cpu"
        says "a second CPU still had some",
        "carrick-kernel model::memory::many::a_frame_beside_a_piece"
            says "no memory, and it had heard of a frame"];
    /// Whoever finds no frame notes who has something on the way, lets go of the lock, and then gets in line with that.
    NotesBeforeItsInLine => ["carrick-ladder whoever_gets_in_line_looks_again"
        says "no memory, and a frame was on its way"];
    /// Whoever becomes the first in line is refused with the last one, though somebody has had something on the way since.
    TheNextOneIsRefusedToo => ["carrick-ladder the_next_in_line_is_not_refused_too"
        says "the next in line was refused as well",
        "carrick-kernel model::memory::many::the_next_in_line_has_heard_of_a_frame"
            says "no memory, and the next in line had heard of a frame"];
    /// Whoever comes takes a free frame, though others stand in line.
    PassesTheLine => ["carrick-ladder a_long_run_holds_nobody_up" says "somebody passed the line"];
    /// A kill takes nobody out of the line. So a program with a thread there goes on only when memory comes.
    NobodyLeavesTheLine => ["carrick-ladder in_line::a_killed_program_leaves_the_line"
            says "the killed have left the line, and everybody else goes on",
        "carrick-ladder in_line::an_exec_ends_siblings_that_want_a_page"
            says "the killed have left the line, and everybody else goes on"];
    /// The first in line is killed. The next one goes by what that one had noted, and is refused though a frame is on its way.
    TheNextOneGoesByOldNotes => ["carrick-ladder the_next_in_line_notes_anew_who_gives"
        says "the next one was refused, and a frame was on its way"];
    /// The first in line has asked for a pocket and is killed. The next one doesn't wait for the answer.
    AKillForgetsTheQuestion => ["carrick-kernel model::pockets::many::the_first_is_killed_before_the_answer" says "PAGE: a pocket appeared while looking for unused pages",
        "carrick-kernel model::pockets::ships::the_first_is_killed_before_the_answer" says "PAGE: a pocket appeared while looking for unused pages"];
    /// The only one in line has asked for a pocket and is killed. The answer finds nobody, so the question stays out, and nobody asks that CPU
    /// again.
    AnAnswerToNobodyDoesntCount => [
        "carrick-kernel model::pockets::many::the_only_one_is_killed_before_the_answer" says "the pages are back, and the question is still out",
        "carrick-kernel model::pockets::ships::the_only_one_is_killed_before_the_answer" says "the pages are back, and the question is still out"];
    /// Whoever is killed in line hears that there is no memory. If a sibling's `execve` did it, the new program ends of that.
    AKillIsNoMemory => ["carrick-ladder a_kill_holds_the_line_up_for_nobody" says "was killed in line",
        "carrick-ladder in_line::an_exec_ends_siblings_that_want_a_page"
            says "the killed have left the line, and everybody else goes on",
        "carrick-ladder in_line::an_exec_ends_a_sibling_whose_call_wants_a_page"
            says "the killed have left the line, and everybody else goes on"];
    /// An `execve` finds no memory for a page of the new program, and a program ends for that. The old one could have gone on.
    ANewSpaceCantDoWithout => ["carrick-guest-linux exec::tests::an_exec_that_fails_changes_nothing" says "a program, with 1 frames"];
    /// A page fault asks for its page as an `mmap` asks for memory. So its own program ends, however small it is.
    APageCanDoWithout => ["carrick-ladder ends::a_small_one_asks_and_a_large_one_ends"
        says "a child without memory is killed, and the first one hears so"];
    /// A killed thread still has something to say to its memory, and has no page for it. It doesn't wait for one.
    AStayingThreadGetsNoMemory => ["carrick-ladder in_line::a_last_word_waits_for_memory"
        says "who is held, and where"];
    /// An unmap takes pages out, and says so only once they are on its list. A flush comes before that.
    AnUnmapTellsNobody => ["carrick-ladder a_touch_waits_for_the_flush_of_an_unmap"
        says "no memory, and some was on its way back"];
    /// The first touch of a new page puts the empty place there on the list of what goes back. So its CPU says that memory is on its way,
    /// and takes a spinlock once more to say that all of it is back.
    AnEmptyPlaceIsOnItsWay => [
        "carrick-ladder rows::a_new_page_takes_few_holds"
            says "holds of a spinlock for the new page",
        "carrick-ladder a_new_page_takes_few_holds"
            says "holds of a spinlock for the new page"];
    /// On the shared-list touch path, the page-table entry is written before the empty slot is claimed.
    ASharedTouchClaimsAfterEntry => [
        "carrick-kernel model::memory::many::a_third_cpu_reads_between_claim_and_entry"
            says "PAGE: an entry for a page that isn't there"];
    /// On the shared-list touch path, a thread that loses the CAS on an empty slot leaks its frame instead of giving it back.
    ALostClaimKeepsItsPage => [
        "carrick-kernel model::memory::many::two_shared_touches_same_page"
            says "what is out"];
    /// A page that a thread touches beside others isn't counted, so a program with threads seems to have less memory than it has.
    ASharedTouchIsntCounted => [
        "carrick-ladder rows::the_most_pages_are_known" says "the most pages after a page that came alone",
        "carrick-kernel model::memory::many::two_shared_touches_different_pages" says "each thread's page counts"];
    /// Two threads touch a page each at the same time, and both write down the same new count.
    TwoTouchesCountOnce => ["carrick-mem counts::tests::two_come_at_once" says "both count"];
    /// One page goes and another one comes. Whoever asks beside that sees the second, and doesn't see that the first has gone.
    ALaterPageIsSeenAlone => ["carrick-mem counts::tests::whoever_asks_never_hears_of_too_many" says "more than there ever were"];
    /// Memory goes, and nobody has noted how much there was.
    ThePeakGoesWithItsPages => [
        "carrick-ladder rows::the_most_pages_are_known" says "the most pages after an unmap",
        "carrick-ladder the_most_pages_are_known" says "the most pages after an unmap"];
    /// On the shared-list touch path, the new page-table entry is written without publishing it.
    ASharedTouchForgetsPublish => [
        "carrick-ladder a_shared_touch_publishes_its_entry_to_another_cpu"
            says "another CPU didn't see the published entry",
        // Nobody will publish it any more. Without the second one, a CPU that a test holds would count as one that still may.
        "carrick-ladder vfork::two_programs_do_what_they_want_in_one_memory" says "a fault that never ends"];
    /// `Tables::look` loads the leaf page-table entry `Relaxed`, so another CPU under `LayoutLock::read`
    /// can see a new entry before seeing the slot claim that preceded it.
    ALookLoadsEntryRelaxed => [
        "carrick-ladder an_entry_is_seen_before_its_place"
            says "PAGE: an entry for a page that isn't there"] only_on "miri";
    /// A touch never uses the shared-list fast path and always takes `LayoutLock::write`.
    ATouchNeverUsesShared => [
        "carrick-kernel model::memory::many::two_shared_touches_different_pages"
            says "a thread sleeps for ever"];
    /// A touch that finds the list busy falls back to `LayoutLock::write` instead of waiting as a reader.
    ABusyListMakesAWriter => [
        "carrick-ladder a_busy_list_makes_no_extra_writers"
            says "exclusive holds in fault path"];
    /// A new code page claimed on the shared path isn't published for instruction fetch before its entry is written.
    ASharedCodePageRunsOldCode => [
        "carrick-ladder a_warm_new_page_runs_no_old_code"
            says "it runs what was in the frame before"];
    /// `repair_shared` skips `!b.list.is_shared()`, claiming a page into a list shared with another space.
    ASharedTouchUsesASharedList => [
        "carrick-ladder a_shared_touch_never_claims_in_a_shared_list"
            says "shared touch claimed into a shared list"];
    /// `repair_shared` skips `mapping.is_touched`, leaving a newly touched mapping marked untouched.
    ASharedTouchSkipsFirstTouch => [
        "carrick-ladder a_shared_touch_never_skips_first_touch"
            says "a first touch on a warm block must mark the mapping touched"];
    /// A list goes, and says so only once all its pages have been counted down.
    AListTellsNobody => ["carrick-ladder a_touch_waits_for_a_list_that_goes_at_a_copy"
        says "no memory, and a list was on its way back"];
    /// The same in a long unmap, but only after it has given way for the first time. Its CPU has given all back there, and what it takes
    /// out from then on is on its way again.
    OnlyTheFirstPieceTells => ["carrick-ladder whoever_is_in_line_has_a_page_at_the_next_pause"
        says "no memory behind the last pause"];
    /// A CPU has given all back, and still says that it has some.
    ACpuGivesForEver => ["carrick-ladder a_pipeline_waits_for_the_memory_of_an_old_program"
        says "PAGE: a CPU goes on, and memory is still on its way there"];
    /// Whoever waits for memory goes on once no CPU has any on its list. On a busy machine that may never be.
    WaitsUntilNobodyGives => ["carrick-ladder a_touch_waits_for_nobody_who_comes_later"
        says "nothing is on its way that it could wait for"];
    /// A CPU has given all back, and there was no frame. Whoever waits for one doesn't hear of that.
    NobodySaysThatAllIsBack => ["carrick-ladder a_touch_waits_for_nobody_who_comes_later"
        says "nothing is on its way that it could wait for"];
    /// A program that has gone on to another memory with `execve` still counts as one that hasn't closed here. If it lives long, the memory
    /// that ends seems to end for as long, and nobody else is picked meanwhile.
    AnExecStaysOpenBehindIt => ["carrick-kernel model::ends::ships::an_exec_out_of_a_memory_that_ends"
        says "a memory that nobody has ends still"];
    /// Every program has let go of a memory, and somebody says that it ends as a whole. That's nobody's end.
    AMemoryOfNobodyEnds => ["carrick-kernel model::ends::ships::a_memory_that_nobody_has_doesnt_end"
        says "nobody has it, and it ends"];
    /// Whoever lets go of a space reads how many programs have it, and writes one less only later. Of two at the same moment, none is
    /// the last.
    TwoHoldsForOneCount => ["carrick-kernel model::memory::many::two_programs_let_go_of_a_space"
        says "a memory goes, and a program of it hasn't closed",
        "carrick-kernel model::memory::ships::two_programs_let_go_of_a_space"
            says "a memory goes, and a program of it hasn't closed"];
    /// Neighbouring frames begin anywhere, and not at a multiple of their size.
    RunNotAligned => ["carrick-ladder neighbouring_frames_or_no_memory" says "aren't aligned"];
    /// A buffer of the wanted length or none at all, even if there is memory for a shorter one.
    ABufferIsAllOrNothing => ["carrick-ladder a_stream_in_memory_that_is_all_in_pieces"
        says "the kernel opens the stream"];
    /// One side of a map may be two higher than the other.
    MapNotLevel => ["carrick-ladder collections_keep_what_they_hold" says "a map isn't level"];
    /// A program's bytes aren't all there yet, and somebody gets them all the same.
    AnUnfilledOneIsGivenOut => ["carrick-ladder nobody_reads_bytes_before_all_are_there"
        says "half of them were given out"];
    /// A portion counts before it has come. Then it doesn't come, and somebody gets bytes that nobody has written.
    APortionCountsTooEarly => ["carrick-ladder a_portion_that_never_came_doesnt_count" says "it never came, and counts"];
    /// There is no room for a long copy, and its caller hears that a page of the program has no memory. So the program ends for that.
    NoRoomIsNoPage => ["carrick-ladder no_memory_for_a_long_copy" says "no room, then no page, then neither"];
    /// A thread is killed in line for a long copy's room, and hears that there is none. So it may answer its program, as if that went on.
    AKillIsNoRoom => ["carrick-ladder a_kill_is_no_lack_of_room" says "it was killed, and hears something else"];
    /// A page is missing behind the first portion of a long copy, and what came in the earlier ones isn't counted.
    OnlyTheLastPortionCounts => ["carrick-ladder a_missing_page_ends_a_long_copy" says "what came before the page"];
    /// Some numbers count as taken, although one between them is free. So nobody gets that one.
    ARowHidesAGap => [
        "carrick-guest-linux descriptors::tests::each_number_is_the_lowest" says "the lowest from",
        "carrick-guest-linux family::tests::each_number_is_the_next_that_is_free"
            says "the next one after"];
    /// Two rows of taken numbers become one, although there is a gap between them. So nobody gets the numbers in there.
    TwoRowsHideAGap => [
        "carrick-guest-linux descriptors::tests::each_number_is_the_lowest" says "the lowest from",
        "carrick-guest-linux family::tests::each_number_is_the_next_that_is_free"
            says "the next one after"];
    /// The search for a free number goes past each one that is taken, and every CPU waits meanwhile.
    EachNumberIsLookedAt => [
        "carrick-guest-linux descriptors::tests::no_hold_is_long" says "too many steps",
        "carrick-guest-linux family::tests::many_numbers_hold_nobody_up" says "too many steps",
        "carrick-ladder a_full_table_holds_nobody_up" says "LOCK: too many steps in one hold"];
    /// One more comes to a row, and the row doesn't know that this is its last one now. The next one takes its place, and it's lost.
    ARowForgetsItsLast => ["carrick-ladder rows_are_what_a_plain_list_would_be" says "a row isn't what it should be"];
    /// A row begins, and those with a higher key are gone.
    ANewRowHasNoneBelow => ["carrick-ladder rows_are_what_a_plain_list_would_be" says "a row isn't what it should be"];
    /// A row goes, and takes those with a higher key along.
    ARowTakesThoseBelow => ["carrick-ladder rows_are_what_a_plain_list_would_be" says "a row isn't what it should be"];
    /// A whole row goes where others wait to be dropped, and only the row is still found there.
    ALooseRowHidesOthers => ["carrick-ladder rows_are_what_a_plain_list_would_be" says "what goes isn't all on one heap"];
    /// A whole row goes, and it counts as one value, however long it was.
    ALongRowCountsAsOne => ["carrick-ladder rows_are_what_a_plain_list_would_be" says "how many have gone"];
    /// One more goes where others wait to be dropped, and those are lost.
    OneMoreHidesTheOthers => ["carrick-ladder rows_are_what_a_plain_list_would_be" says "what goes isn't all on one heap"];
    /// Thousands of values go while a lock is held, and the check for that sees none of them.
    WhatGoesIsntCounted => ["carrick-ladder rows_count_their_steps" says "a step for each that goes"];
    /// A key is behind many others, and nobody counts the way to it.
    TheWayToARowIsntCounted => ["carrick-ladder rows_count_their_steps" says "a step for each lower key"];
    /// Each value of a long row is dropped inside the one before it. A kernel stack has room for a few of those.
    EachGoesInsideTheOneBefore => ["carrick-ladder rows_count_their_steps" says "has overflowed its stack"];
    /// Something has changed at the end of a way into a map, and only the last entry before it hears of that.
    TheWayUpEndsEarly => ["carrick-ladder a_map_keeps_its_order" says "a map isn't level"];
    /// What was between an entry and the one that goes on top of it is lost.
    ATurnLosesASide => ["carrick-ladder a_map_keeps_its_order" says "a map isn't what it should be"];
    /// The same while a map is taken apart. So a file that a process had open may close too early, or never.
    ComingApartLosesASide => ["carrick-ladder collections_keep_what_they_hold"
        says "a map that comes apart loses something"];
    /// A map is taken apart from its lowest key on. So whoever hears that a dying process has closed a pipe may still find one
    /// open that has a higher number.
    ApartFromTheLowest => [
        "carrick-ladder whoever_hears_of_a_low_end_finds_the_high_one"
            says "the high end has gone before the low one",
        "carrick-ladder collections_keep_what_they_hold"
            says "a map that comes apart loses something",
    ];
    /// A page is cut into pieces for the heap, and the last one is forgotten.
    CutLosesAPiece => [
        "carrick-ladder a_heap_that_doesnt_add_up_is_named"
            says "PAGE: a piece of the heap got lost",
        "carrick-ladder two_threads_pass_a_token"
            says "PAGE: a piece of the heap got lost"];
    /// Whoever had a piece of the heap lets go of it, and nobody gives it back.
    APieceIsForgotten => ["carrick-ladder nothing_is_left_after_a_program"
        says "pieces of the heap never came back"];
    /// A long run of frames is split, and nobody has the half that was too much.
    SplitLosesAHalf => ["carrick-ladder as_many_frames_after_2n_rounds" says "PAGE: a frame got lost"];
    /// The last count on a frame goes, and nobody gives the frame back.
    TheLastCountForgetsTheFrame => ["carrick-ladder frames_that_come_back_are_all_there"
        says "PAGE: a frame got lost"];
    /// The kernel keeps a list for a program that may make it very long, and it counts for nobody.
    WhatIsPinnedIsFree => ["carrick-ladder uses::a_sleeper_with_a_long_list_uses_more"
        says "a long list counts for the container"];
    /// Such a list goes, and nobody else gets the CPU before all of it has gone.
    ALongListGoesAtOnce => ["carrick-ladder what_is_pinned_never_moves" says "how often others may have the CPU"];
    /// A list takes each value out before it goes, also one that must not move.
    WhatGoesMovesFirst => ["carrick-ladder what_is_pinned_never_moves" says "a pinned value has moved"];
    /// A page of the heap comes back whole, and stays cut into its old size.
    AnEmptyPageStays => [
        "carrick-ladder the_heap_gives_its_pages_back" says "PAGE: the heap keeps a page that nobody needs",
        "carrick-ladder a_program_starts_after_a_long_list_without_memory"
            says "PAGE: the heap keeps a page that nobody needs",
        "carrick-ladder a_program_starts_after_many_files_without_memory"
            says "PAGE: the heap keeps a page that nobody needs"];
    /// The heap sees that a page is whole, lets go of the lock, and gives the page back later.
    AnEmptyPageGoesLater => ["carrick-kernel model::heap::a_page_empties_beside_a_take"
        says "PAGE: somebody wrote to memory after it was given back"];
    /// A frame is marked as free, but nobody can find it.
    AFreeFrameIsOnNoList => ["carrick-ladder frames_that_come_back_are_all_there"
        says "PAGE: the table and the lists of free frames don't agree"];
    /// Two halves are joined, and the second is still marked as a free run of its own.
    AHalfStaysFree => ["carrick-ladder frames_that_come_back_are_all_there"
        says "PAGE: a free run has a frame that isn't"];
    /// Two halves are joined, and the run begins where the second does.
    AJoinedRunBeginsInTheMiddle => ["carrick-ladder frames_that_come_back_are_all_there"
        says "PAGE: a free run is where none can be"];
    /// A piece goes in front of another on a list, and that one doesn't learn of it.
    ANewPieceIsUnknownToTheNext => ["carrick-ladder frames_that_come_back_are_all_there"
        says "PAGE: somebody wrote to memory after it was given back"];
    /// A stack that somebody had is filled again for the next one. So nobody sees any more how deep it was used.
    ASpareStackIsFilledAgain => ["carrick-ladder a_deep_stack_is_named" says "the next one hides it"];
    /// A thread is gone, and nobody can find its stack.
    AStackThatCameBackIsLost => ["carrick-ladder a_deep_stack_is_named" says "STACK: a stack got lost"];
    /// Every stack that comes back stays, however many there are.
    EverySpareStackStays => ["carrick-ladder stacks_go_back_to_the_frames" says "STACK: more stacks stay than should"];
    /// The frames of a stack go back while a CPU may still reach them.
    StacksGoBeforeTheFlush => ["carrick-ladder stacks_go_back_to_the_frames" says "is still a stack's"];
    /// Another stack may have a place while a CPU may still reach the one that was there.
    PlacesGoBeforeTheFlush => ["carrick-ladder a_place_is_taken_until_the_flush_is_over" says "there is a stack at place"];
    /// A stack goes, and with it what it says about how deep it was used.
    ADeepStackIsForgotten => ["carrick-ladder a_deep_stack_is_named_when_it_has_gone" says "nobody noticed"];
    /// Nobody looks how deep a thread went on its stack.
    NobodyMeasuresStacks => [
        "carrick-ladder a_deep_stack_is_named" says "nobody noticed",
        "carrick-ladder a_stack_in_use_is_measured_too" says "nobody noticed"];
    /// There is no place left for a stack, and the frames that were for it are lost.
    NoPlaceKeepsTheFrames => ["carrick-ladder no_place_for_a_stack_is_no_memory"
        says "frames got lost"];
    /// There is no memory for an object, and what should have been in it is never dropped.
    WhatHasNoRoomIsForgotten => ["carrick-ladder memory_runs_out_at_each_allocation"
        says "something stayed behind"];
    /// Whoever knows an object by its trait takes it for another type, and nobody checks that.
    AnyWayBackIsRight => ["carrick-ladder the_way_back_is_checked" says "a `Ref` says that it's another type"];
    /// An object ends where its last `Ref` is dropped, whatever lock is held there.
    ADropEndsItAtOnce => ["carrick-ladder a_ref_dropped_under_a_lock" says "it ended under the lock"];
    /// An entry of a map doesn't look again at what is below it, once that has changed.
    AnEntryForgetsWhatIsBelow => ["carrick-ladder rows::a_mapping_is_cut_anywhere"
        says "a map's entry is wrong about what is below it"];
    /// A hole is cut into a mapping, and what is behind it is gone too.
    ACutLosesWhatIsBehind => ["carrick-ladder rows::a_mapping_is_cut_anywhere"
        says "what the space says of"];
    /// A mapping goes in another's place. The old one is gone before there is memory for the new one.
    MapTakesOutFirst => ["carrick-ladder a_map_that_fails_changes_nothing" says "it did half of it",
        "carrick-ladder rows::a_touch_comes_between_two_pieces"
            says "a hole where one mapping takes the place of another"];
    /// A mapping goes to a place that is long enough, and there is a higher one.
    AnyGapWillDo => ["carrick-ladder rows::a_mapping_is_cut_anywhere"
        says "what the space says of its highest gap"];
    /// Somebody is killed while it changes a long range, and goes on to the last page.
    AChangeIsDeaf => ["carrick-ladder a_kill_ends_a_change_within_a_turn" says "a change went on"];
    /// It lets go of the list after each piece, and never gives its CPU away.
    AChangeKeepsItsCpu => [
        "carrick-ladder a_long_change_gives_way" says "a long change gives way",
        "carrick-ladder a_long_change_gives_way_after_each_two_mib" says "how often it gives way"];
    /// It gives its CPU away after each piece, however small that is.
    EachPieceGivesWay => ["carrick-ladder rows::each_step_costs_what_it_must"
        says "a small step gives its CPU away"];
    /// Somebody is killed in the middle of a piece, and lets the others go first all the same.
    TheKilledGiveWay => ["carrick-ladder a_kill_ends_a_change_within_a_turn" says "a change went on"];
    /// Others have their turn between two pieces, and the pages of a block that has just gone still wait for this thread.
    ThePagesWaitForTheOthers => ["carrick-ladder a_blocks_pages_go_before_a_pause"
        says "a block's pages, before anybody else has a turn"];
    /// Somebody looks for a mapping, is killed, and goes on to the last one.
    ASearchIsDeaf => ["carrick-ladder a_kill_in_a_pause_ends_a_long_change" says "it was killed: Searched"];
    /// Somebody goes from mapping to mapping, is killed, and goes on to the last one.
    AWalkIsDeaf => ["carrick-ladder a_kill_in_a_pause_ends_a_long_change" says "it was killed: Walked"];
    /// It goes to very many, and never gives its CPU away.
    AWalkKeepsItsCpu => [
        "carrick-ladder a_long_change_gives_way_after_each_two_mib" says "how often it gives way: Walked",
        "carrick-ladder a_long_change_gives_way" says "a long change gives way: Advises"];
    /// Somebody asks whether a page of shared memory is there, and hears only of those that this space has touched itself.
    OnlyItsOwnPagesAreThere => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// The same of a page of an image, which is always there.
    AnImagesPagesArentThere => ["carrick-ladder programs_from_the_manuals" says "mincore: not as on Linux"];
    /// Whoever looks for a mapping goes over all of them in one hold of the list.
    ASearchIsOnePiece => ["carrick-ladder a_long_change_gives_way_after_each_two_mib"
        says "how often it gives way: Searched"];
    /// It looks at a mapping, gives way, and then looks at it again. So the limits count that twice.
    ASearchLooksTwice => ["carrick-ladder a_search_sees_each_mapping_once" says "what a search sees"];
    /// It gives way, and goes on behind the mapping that it hasn't looked at yet.
    ASearchSkipsOne => ["carrick-ladder a_search_sees_each_mapping_once" says "what a search finds"];
    /// Whoever changes a long range keeps the list from its first page to its last.
    NobodyComesInBetween => ["carrick-ladder rows::a_touch_comes_between_two_pieces"
        says "pieces that a touch has to wait for"];
    /// There is a place in the list for the first piece of a change, and none for what comes behind it.
    OnlyTheFirstPieceHasRoom => ["carrick-ladder rows::a_mapping_is_cut_anywhere"
        says "a place for each end was taken"];
    /// Whoever says what a mapping allows hears of it once for each piece. Each time it's shorter, and there may be memory for
    /// the last of them.
    EachPieceIsAsked => ["carrick-ladder rows::a_long_change_is_one" says "what was asked about"];
    /// Each piece of a new mapping becomes one with what is behind it, which is still the old one. So the new one has been
    /// touched as soon as it's there.
    EachPieceJoins => ["carrick-ladder rows::a_long_change_is_one" says "what is new, and nobody has touched"];
    /// Every CPU is interrupted for each piece of a change of rights, and not once for all of it.
    EachPieceFlushes => ["carrick-ladder rows::a_change_costs_one_flush" says "flushes, once the rights are"];
    /// Somebody changes rights, lets go of the list, and flushes only then. Whoever uses a new right in between is refused again and
    /// again, by what its CPU remembers.
    AChangeFlushesLater => ["carrick-ladder rows::a_write_comes_before_the_flush" says "a fault that never ends"];
    /// The same, but only if the change ends early: at a hole, or because its thread is killed.
    AFailedChangeFlushesLater => [
        "carrick-ladder rows::a_write_comes_before_the_flush" says "a fault that never ends",
        "carrick-ladder a_killed_change_flushes_first" says "a fault that never ends"];
    /// The same, and a test build finds it when the list is let go, before any program can.
    NobodyMindsAnOldEntry => ["carrick-ladder rows::a_change_costs_one_flush"
        says "PAGE: the list is let go, and a CPU may still use an old entry"];
    /// The same in the middle of a long change, which flushes at its end. Nobody waits for that.
    NobodyWaitsForANewRight => ["carrick-ladder rows::a_write_comes_before_the_flush"
        says "refusals of a write that is allowed"];
    /// Whoever writes to shared memory in the middle of such a change doesn't wait either.
    OnlyPrivateMemoryWaits => ["carrick-ladder rows::a_write_comes_before_the_flush" says "shared: true"];
    /// Whoever has to wait for a change or a fork waits until it's over, lets go, and gets in line once more to look at the page.
    AWaitForAChangeIsTwo => [
        "carrick-ladder whoever_waits_for_a_right_is_next" says "a second change came before the write",
        "carrick-ladder whoever_waits_for_a_fork_is_next" says "a second fork came before the write"];
    /// The same, but it doesn't get in line for that look. If the next one takes a while to begin, the look comes first, by luck.
    AWaitForAChangeIsNoTurn => [
        "carrick-ladder whoever_waits_for_a_right_is_next" says "a second change came before the write",
        "carrick-ladder whoever_waits_for_a_fork_is_next" says "a second fork came before the write"];
    /// What was in a heap before it shrank is there again when it grows.
    HeapKeepsOldBytes => ["carrick-ladder rows::the_heap_grows_and_shrinks" says "PAGE: a new mapping has old pages"];
    /// A block stays when its last mapping has gone, and so does its page table.
    BlocksStay => ["carrick-ladder rows::what_is_gone_costs_nothing" says "once it's gone"];
    /// A new mapping takes the place of others, and their blocks and page tables stay, with nothing in them.
    BlocksStayUnderANewMapping => ["carrick-ladder rows::what_is_gone_costs_nothing"
        says "places that a new mapping covers"];
    /// A page table goes, and the ones above it stay though nothing is in them.
    UpperTablesStay => ["carrick-ladder rows::what_is_gone_costs_nothing" says "once it's gone"];
    /// A mapping goes, and with it the block that another one still reaches into.
    ABlockGoesWithItsFirstMapping => ["carrick-ladder rows::what_is_gone_costs_nothing"
        says "PAGE: a page table goes, and something is in it"];
    /// Somebody else gets a page table's frame while a CPU may still go through it.
    ATableGoesBeforeTheFlush => ["carrick-ladder rows::what_is_gone_costs_nothing"
        says "a CPU may still go through a table that is somebody else's"];
    /// A page table goes that no page was found through, and the CPUs aren't told.
    ATablesEndIsntFlushed => ["carrick-ladder rows::what_is_gone_costs_nothing"
        says "a CPU may still go through a table that is somebody else's"];
    /// Two mappings side by side that are alike stay two. So the list gets longer with each page that a heap grows by, or whose
    /// rights change and change back.
    NeighboursStayApart => ["carrick-ladder rows::a_heap_that_meets_a_mapping"
        says "a heap takes more for each page it grows by",
        "carrick-ladder rows::alike_neighbours_are_one" says "pieces for pages that are as they were"];
    /// What a personality keeps with a space, such as where a heap begins and ends, isn't in its copy.
    ACopyHasNoNotes => ["carrick-ladder rows::a_heap_that_meets_a_mapping"
        says "a program's heap begins when the program is loaded"];
    /// Nobody can say of a mapping whether a page of it has ever been touched.
    ATouchLeavesNoTrace => ["carrick-ladder rows::alike_neighbours_are_one" says "one that is in use",
        "carrick-ladder a_promise_is_for_one_mapping" says "how a program that asks for much memory ended"];
    /// Only a write counts as a touch, and nobody hears of one behind a read.
    AReadLeavesNoTrace => ["carrick-ladder rows::alike_neighbours_are_one" says "one that is in use",
        "carrick-ladder a_promise_is_for_one_mapping" says "how a program that asks for much memory ended",
        "carrick-ladder promises_are_kept_as_a_list_says" says "one of these has another answer"];
    /// A copy finds that a page is missing or shared, and takes that for the program's mistake.
    ACopyTriesOnce => ["carrick-ladder a_mapping_takes_anothers_place"
            says "there was always a page here",
        "carrick-ladder rows::a_child_writes_from_a_page_it_never_touched" says "a page it never touched",
        "carrick-ladder rows::a_status_goes_into_a_shared_page" says "a shared page"];
    /// A CPU refuses a page that another one has mapped meanwhile, and the kernel takes that for the program's mistake.
    StaleRefusalIsAFault => ["carrick-ladder a_page_mapped_just_now"
        says "a refusal that is out of date isn't the program's mistake"];
    /// Whoever has taken a frame for a page puts it there, and doesn't look what came meanwhile.
    ATouchLooksOnce => ["carrick-ladder rows::two_cpus_touch_one_new_page" says "a write got lost",
        "carrick-ladder rows::a_fork_in_the_middle_of_a_touch" says "a write got lost"];
    /// The first touch of a page takes a frame that nobody needs. It comes back, so nothing is lost but time.
    TouchTakesTwoFrames => [
        "carrick-ladder rows::a_page_comes_at_the_first_touch" says "a page, a block and three tables",
        "carrick-ladder a_fork_costs_exactly_this" says "100 rounds of fork [0, 0, 0, 0] on 1 CPUs"];
    /// Whoever goes through new memory in order takes a fault for each page.
    ATouchBringsOnlyItself => ["carrick-ladder rows::new_pages_in_order_come_together" says "faults at page 3",
        "carrick-ladder a_new_page_costs_exactly_this" says "Fault: 64 in each round, and not 1",
        "carrick-ladder first_touch_makes_no_exit" says "what the 100 MiB cost"];
    /// Whoever touches one page here and one there gets 64 pages each time.
    ATouchAlwaysBringsMany => ["carrick-ladder rows::new_pages_here_and_there_come_alone" says "page 0"];
    /// Memory goes that nobody has touched, such as a thread's stack, and every CPU flushes for it.
    WhatNobodyTouchedIsFlushed => ["carrick-ladder what_nobody_waits_for_costs_exactly_this" says "Flush: 1 in each round, and not 0"];
    /// A touch brings pages from behind the end of its mapping, where there may be another one with other rights.
    ATouchGoesPastItsMapping => [
        "carrick-ladder rows::new_pages_stay_in_their_place" says "up to the end of the mapping",
        "carrick-ladder rows::a_read_stays_in_its_mapping" says "a read went past its mapping",
        "carrick-ladder objects::neighbours_stop_at_the_mapping" says "what came with page 5",
        "carrick-ladder objects::neighbours_are_what_is_mapped_by_then" says "what came beside an unmap"];
    /// The same before its beginning. And whoever touches the first page of a mapping gets many, because pages of another one lie before it.
    ATouchGoesBeforeItsMapping => [
        "carrick-ladder rows::new_pages_stay_in_their_place" says "10 pages of another mapping lie before it",
        "carrick-ladder rows::a_read_stays_in_its_mapping" says "may not be touched"];
    /// A mapping moves away, a block at a time, and a thread touches a page beside it. That brings some of those that move.
    ATouchBringsWhatMoves => [
        "carrick-ladder rows::new_pages_stay_out_of_a_move" says "the old place is empty",
        "carrick-ladder objects::pauses::a_files_pages_stay_out_of_a_move" says "the old place is empty"];
    /// New pages come in a row, also where somebody has a page already.
    NewPagesCoverAnother => ["carrick-ladder rows::new_pages_stay_in_their_place"
        says "PAGE: an entry goes from one page to another"];
    /// A touch would like 64 pages. There aren't so many side by side, and it ends as if there was no memory.
    NewPagesAreNeeded => ["carrick-ladder new_pages_come_alone_without_neighbours" says "there is memory"];
    /// Memory is short, and whoever touches a page takes 63 more that nobody has asked for.
    NobodyLooksHowMuchIsLeft => ["carrick-ladder new_pages_leave_the_last_memory_alone" says "little is left"];
    /// Pages come along with another one, and nobody notes that. So a program that fits without them is killed with them.
    NobodyMarksWhatCameAlong => ["carrick-ladder unused::every_program_gives_them_back" says "pages that came back"];
    /// Whoever finds no memory is refused at once, though there are pages that nobody has used.
    NobodyLooksForUnusedPages => ["carrick-ladder unused::whoever_needs_memory_gets_what_came_along"
        says "pages with others, and alone"];
    /// Somebody looks for such pages in one space, and the others keep theirs.
    OnlyTheFirstSpaceGivesBack => ["carrick-ladder unused::every_program_gives_them_back" says "pages that came back"];
    /// Whoever looks for unused pages waits for a space's list, and still has the space before it. Everybody in line for memory may wait for
    /// that one, and one of them may have the list.
    ALookKeepsTheSpaceBefore => ["carrick-ladder unused::a_look_has_one_space_at_a_time" says "a space that somebody has looked through keeps"];
    /// Pages unmapped from a shared list while memory is short are never marked to be reclaimed once alone (#5045).
    LeftBehindPagesStay => ["carrick-ladder unused::pages_unmapped_without_memory_come_back" says "left-behind pages that came back"];
    /// A fork forgets the left-behind bits of a shared block, so the child never reclaims them when the parent ends.
    AChildForgetsLeftBehind => ["carrick-ladder unused::pages_unmapped_without_memory_come_back" says "left-behind pages that came back: via_child=true"];
    /// A left-behind scan does not treat `moves.to` as mapped while `move_pages` is halfway, and drops moved pages.
    ALeftBehindScanIgnoresMoves => ["carrick-ladder unused::a_left_behind_search_beside_a_move" says "only left-behind page 1025 goes back while move is halfway"];
    /// A reclaim scan skips a space while `layout.moves` is set, so `mremap` fails with `NoMemory` even when its own space has left-behind pages (#5045).
    AMoveSkipsItsOwnLeftBehind => ["carrick-ladder unused::a_move_reclaims_its_own_left_behind_pages" says "mremap reclaims its own left-behind pages"];
    /// A left-behind scan ignores current mappings and drops pages at a place that was mapped again or is still mapped.
    ALeftBehindScanIgnoresMappings => [
        "carrick-ladder unused::a_stale_left_behind_bit_keeps_new_pages"
            says "PAGE: a page table goes, and something is in it",
        "carrick-ladder unused::a_left_behind_search_beside_a_map"
            says "PAGE: a page table goes, and something is in it",
        "carrick-ladder unused::a_left_behind_search_beside_a_fork"
            says "PAGE: a page table goes, and something is in it"];
    /// A marked shared list drops from two owners to one without setting its CPU's alone bit, so an already-asleep waiter never hears of it.
    AListAloneDoesntCount => [
        "carrick-kernel model::memory::many::a_list_becomes_alone_beside_a_waiter" says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::a_list_becomes_alone_beside_a_waiter" says "a thread sleeps for ever"];
    /// A marked shared list drops from two owners to one and sets its alone bit, but omits the wake (`gives_soon`), so an already-asleep waiter never hears of it.
    AListAloneDoesntWake => [
        "carrick-kernel model::memory::many::a_list_becomes_alone_beside_a_waiter" says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::a_list_becomes_alone_beside_a_waiter" says "a thread sleeps for ever"];
    /// Marking a list ignores that the other owner already dropped to one, leaving a stale mark and sending no wake (#5045).
    AMarkIgnoresAlone => ["carrick-mem frames::model::holds::mark_beside_drop_to_one"
        says "either mark or drop-to-one notifies, exactly once"];
    /// Dropping a marked list from two owners to one forgets to report `MarkedAlone`, so nobody hears of it (#5045).
    ADropToOneIgnoresMark => [
        "carrick-mem frames::model::holds::mark_beside_drop_to_one"
            says "either mark or drop-to-one notifies, exactly once",
        "carrick-ladder unused::pages_unmapped_without_memory_come_back"
            says "left-behind pages that came back"];
    /// Dropping a marked list from two owners to one leaves `MARKED` set on count 1 (#5045).
    ADropToOneLeavesMark => ["carrick-mem frames::model::holds::mark_beside_drop_to_one"
        says "an alone list carries no stale mark"];
    /// Marking a list uses relaxed atomic ordering instead of `AcqRel`/`Acquire` (#5045).
    AMarkIsRelaxed => ["carrick-mem frames::model::holds::mark_beside_drop_to_one"
        says "Causality violation"];
    /// Forking a shared marked block shares blindly without checking whether the other owner just dropped to one (#5045).
    AShareDoesntCheckIfStillShared => ["carrick-mem frames::model::holds::fork_beside_drop_to_one"
        says "a shared left-behind block lost its mark"];
    /// `List::share_if_shared` builds and drops a `List` even when `share_if_shared` saw one owner left, freeing a live list (#5045).
    AShareDropsOnMiss => [
        "carrick-ladder unused::a_child_ends_as_its_parent_shares_what_was_left_behind"
            says "PAGE: a frame's count is wrong",
        "carrick-kernel model::memory::many::a_child_ends_beside_a_fork"
            says "PAGE: a frame's count is wrong",
        "carrick-kernel model::memory::ships::a_child_ends_beside_a_fork"
            says "PAGE: a frame's count is wrong"];
    /// A fork shares an unshared block that still holds left-behind pages instead of settling them first (#5045).
    AForkSharesUnsharedLeftBehind => ["carrick-ladder unused::a_fork_settles_unshared_left_behind"
        says "fork settles unshared left-behind pages before sharing"];
    /// A fork settling left-behind turns ignores mapping lookups and shared-frame slot drops in its hold budget, doing all 8 turns in one hold (#5045).
    ALeftBehindTurnCountsOnlyGone => ["carrick-ladder unused::a_fork_settles_shared_left_behind_in_turns"
        says "holds of a fork settling shared left-behind turns"];
    /// They move away with their mapping, and nobody knows that they are at the new place.
    AMoveForgetsWhatCameAlong => ["carrick-ladder unused::what_came_along_may_have_moved" says "pages that moved to 100 first",
        "carrick-ladder unused::a_look_beside_a_move" says "pages that came back"];
    /// A child gets a list in which nobody has looked yet. What nobody has used has two owners then, and can't go back.
    AForkSharesUnusedPages => [
        "carrick-ladder unused::a_fork_leaves_no_unused_page" says "PAGE: maybe nobody has used this page, and two spaces have it",
        "carrick-ladder unused::a_fork_never_meets_its_own_half" says "PAGE: maybe nobody has used this page, and two spaces have it"];
    /// A fork settles all of its space, lets go of the list, and doesn't ask again when it shares. Pages have come along in between.
    AForkSettlesTooEarly => ["carrick-kernel model::memory::ships::a_touch_beside_a_fork"
        says "PAGE: maybe nobody has used this page, and two spaces have it"];
    /// They come along, and nobody notes in which part of the 2 MiB. So a fork takes that for settled.
    ABlockForgetsWhatCameAlong => ["carrick-ladder unused::a_fork_leaves_no_unused_page"
        says "PAGE: maybe nobody has used this page, and two spaces have it"];
    /// A fork looks at all of 2 MiB and more in one hold of the space's list, and in one turn on its CPU.
    AForkSettlesInOneHold => ["carrick-ladder unused::a_fork_settles_in_turns" says "holds of a fork that settles"];
    /// Whoever finds the first word and the last one empty takes the page for empty.
    TheEndsOfAPageAreEnough => ["carrick-ladder unused::one_byte_is_enough" says "of a page is lost"];
    /// Somebody looks for such pages, is killed, and looks at all the others first.
    TheKilledLookOn => ["carrick-ladder unused::a_kill_ends_a_look_within_a_turn" says "looks after a kill at"];
    /// Somebody looks at all pages of a large program, and nobody else has a turn meanwhile.
    ALookKeepsItsCpu => ["carrick-ladder unused::a_kill_ends_a_look_within_a_turn" says "after 512 pages, and once more in the end"];
    /// The same if the program has touched one page in each of many blocks.
    ALookGoesOverAllBlocks => ["carrick-ladder unused::a_look_over_many_blocks_pauses" says "once on its way, and once in the end"];
    /// A page goes back, and another CPU still has its entry, because nobody has told it to flush.
    NobodyFlushesForUnusedPages => ["carrick-ladder unused::somebody_writes_as_a_page_goes" says "a page is still there"];
    /// A page was zeros while others could still write to it, and nobody looks at it again after the flush.
    OnlyTheFirstLookCounts => ["carrick-ladder unused::somebody_writes_as_a_page_goes" says "a write got lost",
        "carrick-ladder unused::somebody_writes_as_a_fork_settles" says "a write got lost beside a fork"];
    /// Somebody has looked for such pages and found none. By the time that he is in line, others have got some, and he is refused.
    OneLookIsEnough => ["carrick-ladder unused::whoever_has_looked_looks_again" says "it was refused, and there are"];
    /// The count of such pages goes up as somebody takes their frames, and not as they get their place. A look in between has seen the count,
    /// and not the pages.
    PagesCountBeforeTheyAreThere => ["carrick-ladder unused::pages_come_along_after_a_look" says "pages that came after a look"];
    /// Such pages move to where somebody has just looked, and he ends as if he had seen them all.
    NobodyHearsOfAMove => ["carrick-ladder unused::pages_move_past_a_look" says "pages that moved past a look"];
    /// After a look that found nothing the count is 0 again. A longer look sees the same number as at its beginning, and new pages came.
    TheCountBeginsAnew => ["carrick-ladder unused::a_look_ends_long_after_another" says "it was refused, and there are"];
    /// Somebody looks for memory while a program has children, and each child comes behind all the others. So he never comes to the last one.
    ALookMeetsWhatCameLater => ["carrick-ladder unused::a_look_ends_beside_a_loop_of_forks"
        says "it goes on looking as long as a program has children"];
    /// A program ends while somebody looks through its space. All that it had goes when the look is over, and others are refused before that.
    NobodyWaitsForWhoLooks => ["carrick-ladder unused::a_program_ends_in_the_middle_of_a_look"
        says "it was refused, and a program has just ended"];
    /// The same, and they are refused as the look is over, before its CPU has given anything back.
    WhoHasLookedGivesNothing => ["carrick-ladder unused::a_program_ends_in_the_middle_of_a_look"
        says "it was refused, and a program has just ended"];
    /// Nobody has an unused page, and somebody has seen that. Whoever asks for memory next goes through all spaces again.
    EachRefusalLooksAgain => ["carrick-ladder unused::whoever_is_refused_again_doesnt_look" says "nothing has come since the last look"];
    /// A call that maps, unmaps or moves finds no memory in the middle of its work, where it can't look for such pages. So it fails.
    AChangeIsRefusedAtOnce => ["carrick-ladder unused::a_change_gets_what_came_along" says "a change was refused after"];
    /// A look beside a change of rights doesn't flush for itself.
    ALookBesideAChangeDoesntFlush => ["carrick-ladder unused::a_look_beside_a_change_of_rights_flushes" says "a page is still there"];
    /// A fork finds no memory in the middle of its work, where it can't look for such pages. So it fails.
    AForkIsRefusedAtOnce => ["carrick-ladder unused::a_fork_gets_what_came_along" says "a fork was refused, with"];
    /// Several pages come to a touch that has waited for them, and count as one run. When the first goes back, all do.
    AWishInLineIsOneRun => ["carrick-ladder unused::a_touch_in_line_gets_pages_and_no_run" says "PAGE: "];
    /// A touch has pages that it would only like, needs a frame for something else, and is refused.
    ATouchKeepsWhatItMayNotNeed => ["carrick-ladder unused::a_touch_gives_back_what_it_may_not_need" says "it has the memory itself"];
    /// A block whose list has become empty keeps its empty list frame and page tables until the space ends.
    EmptyBlocksStay => [
        "carrick-ladder unused::empty_blocks_go_after_left_behind_reclaim"
            says "reclaiming empty blocks gives back data, lists, and page tables",
        "carrick-ladder unused::empty_blocks_go_after_unused_reclaim"
            says "reclaiming empty blocks gives back unused pages, lists, and page tables",
        "carrick-ladder unused::an_unmap_gives_back_an_empty_block"
            says "ordinary unmap gives back empty blocks when an untouched mapping stays",
        "carrick-ladder unused::a_move_with_only_unused_pages_leaves_no_empty_block"
            says "move whose unused pages were reclaimed leaves no empty destination block"];
    /// `move_step` allocates spare page tables for a slice whose unused pages were reclaimed during `make_ready`.
    AMoveTablesAnEmptySlice => ["carrick-ladder unused::a_move_with_only_unused_pages_leaves_no_empty_block"
        says "move_step allocates no page table for an empty slice"];
    /// A look during a move's pause removes a destination block whose unused pages it reclaimed, ignoring `Moves::keeps_empty`.
    ALookDropsAMovesTargetBlock => ["carrick-ladder unused::a_look_beside_a_move_keeps_its_block"
        says "PAGE: nobody has touched this block"];
    /// Nobody writes to the first of 2 MiB that nobody has touched. If the kernel reads there first, the host takes them apart.
    NewMemoryIsReadFirst => ["carrick-ladder new_memory_is_written_first" says "the host has given nothing yet"];
    /// Pages that came for nothing are free only after the next drain point.
    UnusedPagesTakeTheirTime => ["carrick-ladder what_a_wish_took_is_there_for_others" says "free at once"];
    /// Whoever sleeps until a change of rights is over keeps the frames that it took before, and needs none of them.
    ASleeperKeepsItsFrames => ["carrick-ladder whoever_waits_for_a_right_has_no_frames" says "it sleeps, and still has frames"];
    /// Pages that came together are counted as one that is out, and each comes back by itself.
    ARunIsCountedOnce => ["carrick-ladder rows::new_pages_in_order_come_together"
        says "PAGE: more frames came back than were out"];
    /// Whoever has frames for 8 new pages puts them all there, and doesn't look what came meanwhile.
    NobodyLooksAgain => ["carrick-ladder rows::somebody_is_there_before_new_pages"
        says "PAGE: an entry goes from one page to another"];
    /// Memory that may be run comes in rows too, and the CPUs hear only of the first page that there is code.
    NewCodeComesInMany => ["carrick-ladder rows::new_code_comes_page_by_page" says "page 2 of code"];
    /// A mapping takes a little of the heap for each GB.
    AMappingPaysForItsLength => ["carrick-ladder rows::a_large_mapping_costs_nothing"
        says "a terabyte costs more than three pages"];
    /// A child has its parent's mappings, and none of the pages.
    ChildGetsEmptyPages => [
        "carrick-ladder rows::a_child_sees_what_was_there" says "what the child has in page 0",
        "carrick-ladder rows::a_child_touches_what_its_parent_never_had"
            says "a page that nobody had"];
    /// Whoever writes to a page never looks whether others have it too, or its list.
    NobodyCounts => ["carrick-ladder rows::both_write_and_neither_sees_it"
        says "one of them sees what the other wrote"];
    /// The last one that has a page copies it, for nobody.
    LastHolderCopies => [
        "carrick-ladder rows::the_last_one_keeps_the_page" says "it was the last one's",
        "carrick-ladder rows::a_cut_mapping_forks_its_pages_once" says "it's the only one that has page 0",
        "carrick-ladder a_fork_costs_exactly_this" says "copies too many, where 0 pages can cost one",
        "carrick-ladder s7_ends_as_on_linux" says "a child's copy is too old by"];
    /// Nobody asks whether a piece of the heap may be taken. So no test ever tries what happens without one.
    APieceComesUnasked => ["carrick-ladder whatever_is_taken_has_a_place"
        says "something was taken, and nobody had asked"];
    /// Every repair takes a frame before anybody has looked whether it needs one, and most give it back.
    AFrameJustInCase => ["carrick-ladder rows::whoever_writes_first_copies"
        says "ParentFirst: frames, unused ones, copies"];
    /// A frame that was taken for nothing looks like one that was needed.
    UnusedIsntCounted => ["carrick-ladder rows::whoever_writes_first_copies"
        says "ParentBetween: frames, unused ones, copies",
        "carrick-ladder a_handlers_frame_may_lack_either_page" says "frames of them went back unused"];
    /// Whoever writes to a shared page gets only a part of it.
    ACopyIsHalfAPage => ["carrick-ladder rows::both_write_and_neither_sees_it" says "bytes of page 0 got lost"];
    /// Whoever keeps its page may write to it again, and every CPU is interrupted for that (#5214).
    ANewRightFlushes => [
        "carrick-ladder rows::the_last_one_keeps_the_page" says "flushes for a right that comes back",
        "carrick-ladder rows::a_writer_beside_forks_flushes_for_copies_only" says "its child has gone"];
    /// The first refusal does nothing, and only the second one brings the right back. That is a real second fault, and no old entry (#5362).
    ANewRightTakesTwoFaults => [
        "carrick-ladder rows::one_list_has_both" says "left: [2, 0, 0, 0]",
        "carrick-ladder rows::an_old_entry_comes_back" says "an old entry came back"];
    /// Every fault counts as a refusal by an old entry, so nothing would be left of any.
    EachRefusalIsStale => ["carrick-ladder rows::one_list_has_both" says "refusals by an old entry, and only 0 can be"];
    /// A CPU refuses something by an old entry, and nobody says so. It looks like one more fault.
    AStaleRefusalIsNew => ["carrick-ladder rows::an_old_entry_comes_back" says "an old entry came back"];
    /// A page may be written from now on and not run any more, and only the first of it counts. Other CPUs may still run it.
    ARaiseTakesAwayRunning => ["carrick-ladder rights::a_right_that_goes_flushes" says "a CPU may still run the page"];
    /// The entry names another page than the place does, and now one may even write there.
    ARaiseTrustsTheEntry => ["carrick-ladder rights::a_right_is_for_the_page_in_its_place"
        says "went past an entry for another page"];
    /// The next fork doesn't look at that block. So the child has a page that its parent still writes to.
    ARaiseLeavesTheBlockClosed => ["carrick-ladder rows::an_old_entry_does_no_harm"
        says "PAGE: a shared page may still be written"];
    /// A mapping gets the right to write, and so does the entry of a page that others have too.
    ProtectOpensSharedPages => ["carrick-ladder rows::a_right_never_opens_a_shared_page"
        says "a right opened somebody else's page"];
    /// The same for a mapping that had no rights at all.
    ShowOpensSharedPages => ["carrick-ladder rows::a_right_never_opens_a_shared_page"
        says "a right opened somebody else's page"];
    /// A new child that reads what its parent has takes a fault for each page.
    ReadBringsOnlyItself => ["carrick-ladder rows::a_read_brings_what_is_there" says "all others there"];
    /// A read brings the pages around it, and those that others have too may be written.
    ABroughtPageMayBeWritten => ["carrick-ladder rows::nobody_writes_through_what_a_read_brought"
        says "a read opened somebody else's page"];
    /// A read brings a page that may be written, and the next fork doesn't hear of it.
    ABroughtEntryIsForgotten => ["carrick-ladder rows::a_fork_finds_what_a_read_brought"
        says "PAGE: a shared page may still be written"];
    /// A read writes the entries once more that are there already. If one gets a right by that, a CPU goes on refusing by the old one,
    /// because nobody flushes.
    AReadWritesEachEntry => ["carrick-ladder rows::a_read_leaves_what_has_an_entry"
        says "a fault that never ends"];
    /// A write brings the pages around it too. So each one after it has to flush.
    AWriteBringsToo => ["carrick-ladder rows::each_step_costs_what_it_must"
        says "the child's first touch is a write",
        "carrick-ladder rows::a_read_brings_what_is_there" says "a write brings its own page only"];
    /// What a read brings is written, but no barrier follows before the lock opens.
    BroughtEntriesArentPublished => ["carrick-ladder rows::a_read_beside_a_read"
        says "new entries weren't published"];
    /// Somebody is killed while its read brings 2 MiB, and goes on to the last page.
    AReadIsDeaf => ["carrick-ladder a_kill_ends_a_read_within_a_turn" says "a read went on"];
    /// A mapping gets rights in a child that has no page tables there yet, and the kernel counts on them.
    AMappingHasItsTables => ["carrick-ladder rows::a_child_opens_what_it_never_touched"
        says "every table was made"];
    /// A fork lets go of the mappings while the CPUs flush, and takes them again to share the pages.
    AForkFlushesAlone => ["carrick-ladder rows::a_touch_waits_for_a_fork"
        says "a touch begins when a fork is about to flush"];
    /// An entry stays as it is, and the CPUs flush it all the same.
    WhatStaysIsFlushed => [
        "carrick-ladder rows::each_step_costs_what_it_must" says "a right that it has",
        "carrick-ladder the_first_child" says "first_child on 1 CPUs"];
    /// Nobody may write to any page any more, and only then there is no memory for the new space.
    ForkLowersFirst => [
        "carrick-ladder a_fork_without_memory_leaves_the_parent" says "the parent lost a right",
        "carrick-ladder a_new_page_after_a_fork_without_memory"
            says "a fork without memory took a right"];
    /// A touch has a frame, and finds no memory for the rest. Then nobody has that frame any more.
    ATouchLosesItsFrame => ["carrick-ladder a_touch_without_memory_beside_a_fork"
        says "something stayed behind"];
    /// The same, if it has a list for its block and finds no memory for the page tables.
    AMissingTableLosesTheList => ["carrick-ladder a_handlers_frame_may_lack_either_page"
        says "frames are out, and it was"];
    /// Whoever changes a page of 2 MiB changes the list that another space has too.
    ASharedListIsChanged => ["carrick-ladder rows::both_write_and_neither_sees_it"
        says "a fault that never ends",
        "carrick-ladder rows::a_child_touches_what_its_parent_never_had"
            says "a fault that never ends"];
    /// A list of one's own names all pages of the old one, and doesn't count them.
    ACopiedListCountsNothing => ["carrick-ladder rows::both_write_and_neither_sees_it"
        says "PAGE: a frame's count is wrong"];
    /// The old list goes before the new one has counted its pages. So for a moment the other space finds that it has them alone.
    TheOldListGoesFirst => ["carrick-ladder a_parent_comes_in_at_any_look_of_its_child"
        says "what the child has: Writes(0) at look",
        "carrick-ladder rows::two_neighbours_change_one_list_at_once" says "frames for both"];
    /// A new list doesn't count the page that is about to be copied, because that goes in the next step anyway.
    TheNewListLeavesOneOut => ["carrick-ladder rows::a_child_reads_before_it_has_flushed"
        says "PAGE: an entry names another page than the mapping"];
    /// Whoever asks whether others have a page looks at its own count, and not whether they have the whole list.
    OnlyThePageIsAsked => ["carrick-ladder rows::a_right_never_opens_a_shared_page"
        says "a right opened somebody else's page"];
    /// The same the other way round: it looks whether others have the list, and not at the page's own count.
    OnlyTheListIsAsked => ["carrick-ladder rows::three_generations_in_any_order"
        says "written ["];
    /// It looks at the page first, and at the list after that. In between, the other space makes a list of its own.
    ThePageIsAskedFirst => ["carrick-ladder a_parent_comes_in_at_any_look_of_its_child"
        says "what the parent has: Writes(0) at look"];
    /// Whoever unmaps all of a block that another space has too makes a list of its own for it, or leaves the pages there.
    NoBlockGoesWhole => ["carrick-ladder rows::what_goes_in_one_stays_in_the_other"
        says "lists of its own"];
    /// A block that no other space has goes in pieces of 64 pages, with a flush for each.
    OnlyASharedBlockGoesWhole => ["carrick-ladder rows::a_block_goes_in_one" says "flushes"];
    /// The frames of a list aren't given back as neighbours, but one by one.
    EachFrameGoesByItself => ["carrick-ladder rows::a_block_goes_in_one" says "side by side"];
    /// The lock on free memory is held until all frames of a list are back, wherever they lie.
    AllGoInOneHold => ["carrick-ladder rows::a_block_goes_in_one" says "here and there"];
    /// Neighbours come back, and only the first run of them is free again.
    NeighboursLoseTheirRest => ["carrick-ladder rows::a_block_goes_in_one" says "PAGE: a frame got lost"];
    /// A list goes with all its pages, also those that another list names.
    WhatOthersHaveGoesToo => ["carrick-ladder rows::a_block_goes_in_one" says "which the child had too"];
    /// The frame of a list is filled before anybody has read there which frames come back.
    AListGoesBeforeItsPages => ["carrick-ladder rows::a_block_goes_in_one" says "this frame isn't ours to count"];
    /// A block goes whole, and its page table stays, with nothing in it.
    APageTableStays => ["carrick-ladder rows::what_goes_in_one_stays_in_the_other"
        says "frames for that"];
    /// A block goes whole, and lets go of its list before every CPU has forgotten the pages.
    AListGoesBeforeTheFlush => ["carrick-ladder rows::a_child_reads_before_it_has_flushed"
        says "the child reads what its parent wrote",
        "carrick-ladder rows::the_last_mapping_keeps_its_pages_until_the_flush" says "and 512 pages may be in use"];
    /// A heap that another space has too gets smaller only if there is memory for a list of its own.
    AShrinkNeedsMemory => [
        "carrick-ladder a_shared_heap_shrinks_without_memory" says "a smaller heap without memory",
        "carrick-ladder giving_back_shared_pages_needs_no_memory" says "pages from"];
    /// The same for pages that a program only throws away. Its mapping still reaches them, so it goes on seeing them.
    WhatIsForgottenMayStay => ["carrick-ladder forgets::a_relative_keeps_what_another_forgets"
        says "without memory for a list of its own"];
    /// A program throws a page away, and goes on seeing it, because its CPU remembers where it was.
    AForgetDoesntFlush => ["carrick-ladder rows::a_forgotten_page_is_gone_everywhere" says "a CPU still has page"];
    /// A program throws away all pages of a block, and the block stays with its list and its page table.
    ForgottenBlocksStay => ["carrick-ladder forgets::what_is_forgotten_goes_back" says "frames are still out"];
    /// A mapping isn't for the copy of a space, and is there all the same.
    ACopyHasEveryMapping => ["carrick-ladder forgets::a_copy_has_what_goes_along"
        says "what a copy has of a mapping that stays"];
    /// It isn't there, but the copy has a hand on its pages. So they stay in use after its owner has let go of them.
    ACopyHasEveryBlock => ["carrick-ladder forgets::a_copy_has_what_goes_along" says "frames that a copy holds on to"];
    /// There was no memory for that, so its pages stayed in the list. Whoever maps something there doesn't look for them.
    WhatStayedIsSeenAgain => ["carrick-ladder a_shared_heap_shrinks_without_memory"
        says "PAGE: a new mapping has old pages"];
    /// Whoever lets go of a list looks first whether others have it, and lets go after that. Two that do so at once both leave the
    /// pages to the other.
    LooksIfItsTheLast => [
        "carrick-ladder a_parent_comes_in_at_any_look_of_its_child" says "something stayed behind",
        "carrick-ladder rows::two_that_leave_one_list_at_once" says "frames left"];
    /// The first one that lets go of a list takes the pages with it.
    TheFirstEmptiesTheList => [
        "carrick-ladder rows::both_write_and_neither_sees_it"
        says "one of them sees what the other wrote",
        "carrick-ladder a_parent_comes_in_while_its_child_finds_no_memory_to_write"
        says "what the child has, done: false",
        "carrick-ladder a_parent_comes_in_while_its_child_finds_no_memory_to_touch"
        says "what the child has, done: false",
        "carrick-ladder a_parent_comes_in_while_its_child_finds_no_memory_to_fork"
        says "what the child has in the end",
        "carrick-ladder a_parent_comes_in_while_its_child_finds_no_memory_to_unmap"
        says "PAGE: an entry names another page than the mapping",
        "carrick-ladder a_parent_comes_in_while_its_child_finds_no_memory_to_map_over"
        says "PAGE: an entry names another page than the mapping",
        "carrick-ladder a_parent_comes_in_while_its_child_finds_no_memory_to_open"
        says "PAGE: an entry names another page than the mapping"];
    /// An entry lets a program write, and the next fork doesn't hear of it. So it leaves out that block.
    AnOpenEntryIsForgotten => ["carrick-ladder rows::a_fork_finds_each_open_page"
        says "PAGE: a shared page may still be written"];
    /// A fork takes its note that a block is open before it has looked at the pages, and is killed in the middle. The next one
    /// leaves out that block.
    TheNoteGoesFirst => ["carrick-ladder a_kill_ends_a_fork_within_a_turn"
        says "PAGE: a shared page may still be written"];
    /// A fork is done with a block as soon as it has come to some pages. Another mapping there has more.
    TheNoteGoesWithTheFirstPages => ["carrick-ladder rows::a_fork_finds_each_open_page"
        says "PAGE: a shared page may still be written"];
    /// A fork goes over all pages each time, also where nobody has written since the last one.
    AForkLooksEverywhere => ["carrick-ladder a_fork_looks_only_where_somebody_wrote" says "looks at frames"];
    /// A fork goes on behind the next block, and not with it.
    AChildMissesABlock => ["carrick-ladder rows::a_child_opens_what_it_never_touched"
        says "in the child"];
    /// A fork takes a block for 512 addresses of the user half. The last one has only 511.
    AForkWalksAddresses => ["carrick-ladder rows::a_child_has_the_highest_pages"
        says "a range is in the user half"];
    /// A fork keeps the list from its first mapping to its last page, and never gives way.
    AForkIsOnePiece => [
        "carrick-ladder a_long_fork_goes_in_pieces" says "a long piece of a fork",
        "carrick-ladder a_long_fork_gives_way" says "a long fork gives way",
        "carrick-ladder a_kill_comes_in_the_middle_of_a_long_fork" says "a long fork on one CPU"];
    /// A program has very many mappings or pages, and nobody else gets its CPU until it has forked.
    AForkKeepsItsCpu => [
        "carrick-ladder a_long_fork_gives_way" says "a long fork gives way",
        "carrick-ladder a_kill_comes_in_the_middle_of_a_long_fork" says "a long fork on one CPU",
        "carrick-ladder vfork::a_long_fork_in_a_lent_memory_gives_way" says "who has a CPU after"];
    /// Somebody needs a page again that a fork has just taken the right for, and gets a new one before the fork is over.
    ATouchGoesOnBesideAFork => [
        "carrick-ladder rows::a_child_sees_one_moment" says "a child sees a write without the one before it",
        "carrick-ladder vfork::a_long_fork_in_a_lent_memory_gives_way" says "who has a CPU after",
        "carrick-ladder unused::a_touch_waits_for_a_fork_that_settles"
            says "a child has a page that came in the middle of its fork",
        "carrick-ladder meetings::a_write_to_a_full_pipe_beside_a_fork"
            says "a writer or reader went past a fork in progress"];
    /// A fork waits for a pipe's turn while holding `layout.is_forking`, deadlocking with a writer.
    AForkTakesAPipesTurn => [
        "carrick-ladder meetings::a_write_to_a_full_pipe_beside_a_fork"
            says "the fork waited for the pipe's turn"];
    /// A fork has no memory, or is killed, and still says that it's under way.
    AFailedForkIsNeverOver => [
        "carrick-ladder a_new_page_after_a_fork_without_memory" says "nobody else changes or forks this space",
        "carrick-ladder a_kill_ends_a_fork_within_a_turn" says "nobody else changes or forks this space",
        "carrick-ladder unused::a_kill_ends_a_fork_that_settles" says "nobody else changes or forks this space",
        "carrick-ladder unused::a_refused_fork_that_has_settled" says "nobody else changes or forks this space"];
    /// Its unfinished child still has some of the lists when somebody else may have the space's list again.
    AFailedForkKeepsTheLists => ["carrick-ladder a_page_comes_as_a_fork_is_killed"
        says "PAGE: a shared list has a page that may be written"];
    /// A fork has no memory, and lets go of the space's list to look for pages that nobody has used. It says that it's over, though its
    /// unfinished child has some of the lists.
    AForkThatLooksSaysNothing => ["carrick-ladder a_page_comes_as_a_fork_has_no_memory"
        says "PAGE: a shared list has a page that may be written"];
    /// All of them go in one hold, however many there are.
    AFailedForkGoesInOneHold => ["carrick-ladder a_page_comes_as_a_fork_is_killed"
        says "waits for a killed fork's"];
    /// They go in several pieces, and after the first one the fork says that it's over.
    AFailedForkIsOverEarly => ["carrick-ladder a_page_comes_as_a_fork_is_killed"
        says "PAGE: a shared list has a page that may be written"];
    /// Somebody is killed while it forks, and goes on to the last page.
    AForkIsDeaf => [
        "carrick-ladder a_kill_ends_a_fork_within_a_turn" says "a fork went on",
        "carrick-ladder a_kill_stops_a_fork_of_very_many_mappings" says "a fork goes on after a kill",
        "carrick-ladder unused::a_kill_ends_a_fork_that_settles" says "a fork went on"];
    /// A change of rights goes from the first page table down to the last for each page, and not once for 64 neighbours. A fork
    /// does that for all that its program has.
    EachPageGoesDownItself => ["carrick-ladder a_fork_goes_down_once_for_a_turn"
        says "looks at frames for 2 MiB more"];
    /// A page is where the name of a page table should be, and whoever comes by takes that for "no table here". So a fork leaves
    /// what lies below as it was, and the look at every entry after it doesn't see that either. And a space that ends keeps the
    /// table that was there.
    APageAmongTablesIsPassedOver => [
        "carrick-ladder a_change_of_rights_stops_at_a_page_among_tables" says "went past a page",
        "carrick-ladder a_forks_own_check_stops_at_a_page_among_tables" says "went past a page",
        "carrick-ladder a_touch_stops_at_a_page_among_tables"
            says "a table takes the place of another",
        "carrick-ladder the_end_of_a_space_stops_at_a_page_among_tables" says "went past a page"];
    /// The old page's entry has gone, and only then there is no memory for the new page.
    BreakTakesOutFirst => ["carrick-ladder a_repair_without_memory_changes_nothing" says "a page went"];
    /// The CPUs still have the old code of the frame that a copied page gets.
    CopiedCodeNotPublished => ["carrick-ladder a_copied_page_runs_its_own_code"
        says "it runs other code"];
    /// The same for a page that nobody has touched. A program that runs its zeros runs what was in the frame before.
    ZerosNotPublished => ["carrick-ladder a_new_page_runs_no_old_code"
        says "it runs what was in the frame before"];
    /// The same on real CPUs. Each remembers what it ran in that frame, though zeros are there now.
    ANewPageRunsOldCode => ["carrick-ladder code_runs_whichever_way_it_comes"
        says "a CPU ran old code, and it was another program's"]
        only_on "aarch64";
    /// No CPU hears that it may not write any more, because the page has two owners now.
    ForkDoesntFlush => ["carrick-ladder rows::a_fork_beside_a_writer"
        says "the child sees what came after the fork"];
    /// Two threads fork at once. The second finds nothing to flush, and doesn't wait until the first has.
    ForksGoTogether => ["carrick-ladder rows::two_forks_of_one_space"
        says "a thread writes to a page that its child has"];
    /// Whoever repairs a page only keeps the mappings from changing while it copies, and not the other repairs.
    BreaksBesideAnother => ["carrick-ladder rows::two_cpus_break_one_page"
        says "copies of one page"];
    /// A page is another one from now on, and the CPUs aren't told. Whoever wrote to it finds out first, because its own
    /// CPU goes on refusing.
    BreakDoesntFlush => [
        "carrick-ladder rows::a_reader_never_sees_the_old_page" says "a fault that never ends",
        "carrick-ladder futexes::a_futex_in_a_page_that_a_fork_copies" says "a fault that never ends",
        "carrick-ladder futexes::a_futex_copy_wakes_a_sleeper" says "a fault that never ends"];
    /// Somebody lets go of a page before every CPU has flushed it. So the other owner takes it for its own.
    CountGoesBeforeTheFlush => ["carrick-ladder rows::an_old_page_goes_after_the_flush"
        says "the parent reads what its child wrote",
        "carrick-ladder rows::the_last_mapping_keeps_its_pages_until_the_flush" says "and 64 pages may be in use"];
    /// The kernel repairs a page for its own copy, and lets go of the mappings before the bytes are there.
    RepairLetsGoBeforeTheBytes => ["carrick-ladder rows::a_fork_beside_a_copy"
        says "copies of two pages",
        "carrick-ladder meetings::a_call_gives_its_answer_beside_forks"
            says "the bytes don't come with the repair"];
    /// The same, and a page that is refused once more after its repair counts as one that isn't there. In the old carrick a fork in
    /// between ended the whole run (#4374).
    ASecondRefusalIsAFault => ["carrick-ladder meetings::a_call_gives_its_answer_beside_forks"
        says "what a call says beside forks"];
    /// Whoever sees that it is the last one with a page doesn't look what the others did with it.
    TheLastOwnerDoesntLook => ["carrick-ladder the_last_owner_sees_what_the_others_did"
        says "Data race detected"] only_on "miri";
    /// Whoever writes to a shared page gets a copy, and never lets go of the old one.
    ACopyKeepsTheOldPage => [
        "carrick-ladder rows::a_fork_gives_back_every_frame"
            says "a frame stayed behind",
        "carrick-ladder nothing_is_left_after_two_thousand_children"
            says "what a process has after 1000 children",
        "carrick-ladder threads_leave_nothing::two_thousand_exit"
            says "what a process has after 1000 threads, and after 2000, on 1 CPUs (exit)",
    ];
    /// Somebody takes pages out of the tables, and never tells the other CPUs.
    ShootdownIsDropped => ["carrick-ladder an_unmapped_page_is_gone_everywhere"
        says "PAGE: nobody released a shootdown"];
    /// A space keeps a count on its first page table, so the frame never comes back.
    RootStaysOut => ["carrick-ladder an_empty_space_gives_back_its_root"
        says "the tables of old spaces came back"];
    /// A space loses every page table but its first.
    TablesStayOut => ["carrick-ladder a_space_gives_back_every_frame" says "a frame stayed behind"];
    /// New entries are written, but no barrier follows before the lock opens.
    EntriesNotPublished => ["carrick-ladder a_space_gives_back_every_frame"
        says "new entries weren't published"];
    /// A right or a page is taken away in the page tables, and the CPUs aren't told.
    ProtectDoesntFlush => [
        "carrick-ladder a_page_of_a_pocket_has_no_old_entry"
            says "an old entry leads to a page of a pocket",
        "carrick-ladder rows::a_right_goes_everywhere" says "a right was still there",
        "carrick-ladder rows::an_unmapped_page_is_gone_everywhere" says "a right was still there",
        "carrick-ladder rows::a_mapping_takes_anothers_place" says "a page of before",
        "carrick-ladder rights::a_touch_in_the_middle_of_a_change" says "ahead of the change, with only"];
    /// The pages go back first, and the CPUs hear of it after that. Until then a copy writes to somebody else's memory.
    PagesGoBeforeTheFlush => [
        "carrick-ladder unmap_beside_a_copy" says "a copy writes to a page that goes back",
        "carrick-ladder rows::unmap_beside_a_copy" says "a copy writes to a page that goes back"];
    /// They go once every CPU has been asked, and not once every CPU has answered.
    PagesGoDuringTheFlush => ["carrick-ladder rows::the_last_mapping_keeps_its_pages_until_the_flush"
        says "every CPU has been asked"];
    /// A CPU that remembers the page without the new right refuses once more. That is right for one page that somebody writes to:
    /// `Tables::adds_write`. But here it may be a whole mapping, and one flush does for all of it.
    /// AMD's look at the page table again first (AMD64 manual, Vol. 2, "Invalidation of Table Entry
    /// Upgrades"), so there only the number of flushes shows it. An Apple M4 does refuse, and there
    /// `a_right_goes_everywhere` fails too.
    AddedRightDoesntFlush => ["carrick-ladder a_change_costs_one_flush"
        says "flushes, once the rights are Some(Rights { write: true"];
    /// Only the first of the pages that changed is flushed. An x86-64 CPU drops everything if there are many,
    /// so it takes a few.
    /// At which change it shows is up to the CPU, which may drop a page by itself.
    FlushesOnePage => ["carrick-ladder a_change_costs_one_flush" says ", with "];
    /// The CPU's own copy goes to the program that runs here, whichever was meant.
    CopiesIntoAnySpace => ["carrick-ladder rows::a_copy_into_another_space"
        says "what the other one has",
        "carrick-ladder rows::a_copy_in_pieces_into_another_space" says "it was for another program"];
    /// A copy over several pieces stops, and says how far it got in the last one alone.
    OnlyTheLastPieceCounts => ["carrick-ladder rows::a_copy_in_pieces_into_another_space"
        says "how far it got in all pieces"];
    /// A number that begins in front of a hole goes there as far as it can.
    HalfANumberIsThere => ["carrick-ladder programs_from_the_manuals" says "half_there: not as on Linux"];
    /// A number that straddles a page edge makes the second page ready before checking the first.
    TheSecondPageComesFirst => [
        "carrick-ladder a_whole_write_checks_the_first_page_first"
            says "unmapped first page under no memory: got Err(NoMemory)",
        "carrick-ladder a_whole_write_faults_on_its_first_page_without_memory"
            says "how: OutOfMemory"];
    /// Bytes that nobody changes begin again with each page that the kernel fills itself.
    BytesStartOver => ["carrick-ladder rows::bytes_that_nobody_may_change" says "other bytes"];
    /// The kernel copies by itself, and asks for one byte less of the program's page than it has.
    ACopyTakesLessOfThePage => ["carrick-ladder rows::bytes_that_nobody_may_change" says "a copy from one length to another"];
    /// A copy finds no memory on its way. What it has copied by then doesn't count.
    NoMemoryForgetsTheBytes => ["carrick-ladder a_copy_in_pieces_goes_on_after_no_memory"
        says "after 0 bytes"];
    /// The kernel looks for a page in another program's space, lets go of the mappings, and moves the bytes after that.
    TheBytesComeTooLate => ["carrick-ladder rows::a_copy_beside_an_unmap"
        says "somebody wrote to memory after it was given back"];
    /// The kernel makes one page ready for a copy, and takes the whole copy for done.
    RepairForgetsTheRest => [
        "carrick-ladder rows::a_copy_into_another_space" says "a new page is empty",
        "carrick-ladder handlers::a_signal_in_the_middle_of_an_mmap" says "nobody has come to place 4",
        "carrick-ladder handlers::a_frame_is_written_beside_a_change" says "the frame is half written before the change",
        "carrick-ladder s6_ends_as_on_linux" says "a wrong byte after a fork, at "];
    /// A program that only reads a file takes a page of memory for each page of it.
    AReadTakesACopy => [
        "carrick-ladder objects::a_page_that_is_only_read_takes_no_frame"
            says "a block and three tables",
        "carrick-ladder objects::two_spaces_touch_an_image_page_together"
            says "CPU 1 first read takes zero copies",
        "carrick-guest-linux read::tests::two_containers_touch_one_image_page_together"
            says "two containers share the image page with zero copies on read"];
    /// The entry of an image's page says that the program may write there.
    AnImagePageIsWritable => [
        "carrick-ladder objects::a_write_copies_and_the_image_stays"
            says "a program may write to an image's page",
        "carrick-ladder objects::a_right_that_comes_and_goes"
            says "a program may write to an image's page",
        "carrick-ladder objects::two_spaces_touch_an_image_page_together"
            says "a program may write to an image's page",
        "carrick-guest-linux read::tests::two_containers_touch_one_image_page_together"
            says "a program may write to an image's page"];
    /// A fork takes an image's page for one of RAM, and counts it.
    AnImagePageIsCounted => [
        "carrick-ladder objects::a_child_shares_what_it_should"
            says "this frame isn't ours to count",
        "carrick-ladder objects::a_right_that_comes_and_goes"
            says "this frame isn't ours to count",
        "carrick-ladder objects::two_spaces_touch_an_image_page_together"
            says "this frame isn't ours to count",
        "carrick-guest-linux read::tests::two_containers_touch_one_image_page_together"
            says "this frame isn't ours to count"];
    /// A program writes to an image's page that it has read, and gets another one. The CPUs aren't told.
    AnImagesPageIsRemembered => ["carrick-ladder objects::a_reader_never_sees_the_images_page"
        says "it reads the image's page"];
    /// Behind the last page of a file there are more, with zeros.
    PastTheEndIsZeros => ["carrick-ladder objects::behind_the_end_is_sigbus" says "Writes: page 3 of a mapping with 3"];
    /// In a damaged image, something is behind the end of a file. A program that maps the file sees it.
    ARestIsntLookedAt => ["carrick-ladder objects::the_rest_of_the_last_page_is_zero" says "a copy, and nobody has to hear of it"];
    /// What is left of a mapping shows its file from the beginning.
    ACutBeginsAnew => ["carrick-ladder objects::a_cut_shows_the_same_bytes" says ", which is Of("];
    /// A part of a mapping moves, and shows the first pages of what the whole mapping showed.
    AMovedPartBeginsAnew => ["carrick-ladder objects::a_cut_shows_the_same_bytes" says ", which is Of("];
    /// Two mappings side by side become one, though the second one doesn't go on where the first one ends.
    StrangersAreJoined => ["carrick-ladder objects::strangers_stay_apart" says "one mapping: a page is left out"];
    /// Files that lie at the same place in two images become one mapping.
    TwoImagesAreOne => ["carrick-ladder objects::two_images_stay_apart" says "a page of another image",
        "carrick-ladder objects::whose_a_place_in_a_file_is" says "a file of another image"];
    /// Two mappings of one file become one, though the second one may have less. Then it can get as much as the first one.
    LimitsArentCompared => ["carrick-ladder objects::limits_stay_apart" says "it got more than its limit"];
    /// Two CPUs touch a file's pages, and the counter of the second one is a little behind. The file's time goes back.
    AnOlderTouchComesBack => ["carrick-mem file::tests::the_latest_touch_stays" says "the later one of the two"];
    /// A program writes into a file through a mapping, and the file keeps its old time.
    AWriteThroughAMappingHasNoTime => ["carrick-ladder bytes::a_write_through_a_mapping_has_a_time" says "the first write to a page"];
    /// A program writes to its own copy of a file's page, and the file gets a new time.
    ACopyIsAWriteToTheFile => ["carrick-ladder bytes::a_write_through_a_mapping_has_a_time" says "only its program sees that"];
    /// Two mappings go on in one file, and keep different things, such as two open files of Linux. They become one, and that keeps only the first.
    WhatTheyKeepIsntCompared => ["carrick-ladder objects::what_two_keep_stays_apart" says "two mappings, and each keeps its own"];
    /// What is left of a mapping after a cut, and a child's copy, don't keep what the whole one kept.
    APartKeepsNothing => ["carrick-ladder objects::the_last_part_lets_go" says "a part is still mapped"];
    /// The length of the second mapping says where it has to go on in the file, and not the length of the first one.
    TheNextOnesLengthCounts => ["carrick-ladder objects::a_long_one_goes_on_behind_a_short_one" says "one mapping, from page 1"];
    /// A program may write to a shared mapping of an image. It gets a copy, and nobody else sees what it writes.
    AnImageIsSharedToWrite => ["carrick-ladder objects::nobody_shares_an_image_to_write" says "a new one"];
    /// A program runs an image's page, and the CPUs have never heard that it's code.
    ImageCodeNotPublished => ["carrick-ladder objects::an_images_code_runs" says "it runs other code"];
    /// After a fork, whoever writes to shared memory gets a page of its own.
    ASharedPageIsCopied => ["carrick-ladder rows::both_find_the_same_new_page" says "a page of shared memory"];
    /// Two programs bring the same page of shared memory, and the second one doesn't look again.
    TheSecondBringsItsOwn => ["carrick-ladder rows::two_bring_one_page_at_once" says "each sees what both wrote"];
    /// Whoever asks whether others have a page looks at the list first, also for shared memory. Parent and child have one list, so
    /// each gets a page of its own.
    AForkTakesSharedMemoryApart => ["carrick-ladder rows::one_list_has_both" says "page 0 of 0, in",
        "carrick-ladder rows::a_fork_leaves_shared_memory_open" says "a fork",
        "carrick-ladder a_parent_comes_in_at_any_look_of_its_child" says "what is shared: Touches at look",
        "carrick-ladder objects::random::random_programs" says " of program "];
    /// A page of shared memory, or of an image, takes no memory of the space's own. So whoever shows it for the first time leaves
    /// the list as it is, though another space has it too.
    OnlyAPageOfItsOwnChangesTheList => ["carrick-ladder rows::one_list_has_both" says "PAGE: a list changes that another space has too",
        "carrick-ladder objects::a_child_shares_what_it_should" says "PAGE: a list changes that another space has too"];
    /// A fork goes over 2 MiB in which it finds a private page, and makes the shared memory there read-only as well. So the parent
    /// faults at each page of it.
    AForkTakesWriteAway => ["carrick-ladder rows::one_list_has_both" says "page 0 of 0, in",
        "carrick-ladder rows::a_fork_leaves_shared_memory_open" says "the parent goes on writing",
        "carrick-ladder rows::a_writer_of_shared_memory_goes_on" says "a fault afterwards",
        "carrick-ladder objects::pauses::shared_memory_goes_on" says "a fault of the parent, after the fork"];
    /// A file takes a long place in pieces, and each piece begins with the file's first page again.
    TheRestBeginsAnew => ["carrick-ladder objects::pauses::a_file_goes_in_pieces" says "after all of it"];
    /// The last mapping of shared memory goes in the first piece of a long unmap, and the memory itself only with the last one.
    AnObjectWaitsForTheOthers => ["carrick-ladder objects::pauses::shared_memory_goes_before_a_pause"
        says "shared memory, before anybody else has a turn"];
    /// A container has gone, and the page that showed its programs the time stays.
    ALivePageStays => ["carrick-ladder clock::a_page_goes_with_its_container"
        says "frames and pieces after more containers"];
    /// Somebody writes to shared memory, and the next fork looks at all of those 2 MiB, though it leaves everything there as it is.
    SharedMemoryOpensItsBlock => ["carrick-ladder a_fork_looks_only_where_somebody_wrote" says "blocks and flushes for shared memory"];
    /// Somebody gets a private mapping of shared memory, and what they write there everybody sees.
    APrivateWriteIsEverybodys => ["carrick-ladder nobody_gets_a_copy_of_shared_memory" says "a private mapping of it"];
    /// Whoever touches a new page of shared memory brings it before they know that there is memory for its place too. If there
    /// isn't, it stays, and nobody has it mapped.
    ItComesWithoutAPlace => ["carrick-ladder shared_memory_comes_only_where_it_has_a_place" says "frames"];
    /// Another process maps shared memory, and nobody counts that it has the page too.
    ASecondHolderIsntCounted => ["carrick-ladder rows::a_writer_of_shared_memory_goes_on" says "a frame came back that wasn't out",
        "carrick-ladder programs_from_the_manuals" says "a frame came back that wasn't out"];
    /// The last mapping of shared memory goes, and its pages stay behind.
    AnObjectKeepsItsPages => ["carrick-ladder rows::the_last_one_frees_it" says "shared memory stayed behind"];
    /// A program may read one page of the kernel's file. It asks for two, and finds what is behind it there.
    MoreOfTheKernelIsBehind => ["carrick-ladder a_program_reads_a_page_of_the_kernel" says "the page behind it"];
    /// Two pieces of shared memory side by side become one mapping, and the second one shows the first one's object.
    AllNewMemoryIsOne => ["carrick-ladder rows::what_is_left_shows_the_same_pages" says "two objects side by side"];
    /// Shared memory has ended, and the next piece gets its address. Whoever still means the old one finds the new one.
    AnObjectsAddressIsItsName => [
        "carrick-ladder rows::nobody_gets_a_number_twice" says "one name for two objects",
        "carrick-ladder nobody_gets_a_number_twice" says "one name for two objects",
        "carrick-ladder futexes::a_shared_futex_keeps_its_object"
            says "a new shared futex woke a waiter on a freed object"];
    /// The same for a program's memory.
    ASpacesAddressIsItsNumber => ["carrick-ladder rows::nobody_gets_a_number_twice" says "one number for two spaces"];
    /// Two programs have mapped other parts of the same memory, and whoever asks counts from where each mapping begins. So they don't
    /// find each other, or find somebody else.
    APlaceCountsFromTheMapping => [
        "carrick-ladder rows::whose_a_place_is" says "the same byte at another address",
        "carrick-ladder objects::whose_a_place_in_a_file_is" says "the same byte at another address"];
    /// All of a page counts as one place.
    APageIsOnePlace => [
        "carrick-ladder rows::whose_a_place_is" says "the byte behind it",
        "carrick-ladder whose_a_place_is" says "the byte behind it"];
    /// A place in shared memory looks like one that only this program has.
    ASharedPlaceIsACopy => ["carrick-ladder rows::whose_a_place_is" says "everybody has it"];
    /// Somebody owns a place where nobody may do anything.
    WhatIsShutIsSomebodys => ["carrick-ladder rows::whose_a_place_is" says "nobody may read there"];
    /// And one behind the end of what is mapped.
    ThereIsNoEnd => [
        "carrick-ladder rows::whose_a_place_is" says "behind the object",
        "carrick-ladder objects::whose_a_place_in_a_file_is" says "behind the file"];
    /// A program reads a page of a file, and the one beside it, which it has written to, is the file's again.
    NeighboursCoverAnOwnPage => ["carrick-ladder objects::neighbours_stop_at_a_page_of_its_own" says "a page of its own"];
    /// A page comes with its neighbour, and nobody looks whether all of it is the file's.
    ANeighbourIsShownWhole => ["carrick-ladder objects::neighbours_stop_at_the_end_of_the_file" says "what came with page 0"];
    /// A program runs a page that came with its neighbour, and the CPUs have never heard that it's code.
    ANeighboursCodeNotPublished => ["carrick-ladder objects::an_images_code_runs" says "it runs other code"];
    /// Somebody who may only read a shared file gets the right to write to it.
    ProtectGivesMore => ["carrick-ladder objects::protect_cant_give_more" says "later"];
    /// A copy that was stopped goes on, and writes to its beginning once more.
    CopyStartsAgain => ["carrick-ladder a_copy_carries_on_where_it_stopped" says "it went on somewhere else"];
    /// A CPU still has the page's old code when the new code may run.
    CodeNotPublished => ["carrick-ladder code_runs_once_it_may" says "a CPU ran old code"]
        only_on "aarch64";
    /// The same for a page that may be run from the start, or whose rights had all gone.
    ShownCodeNotPublished => [
        "carrick-ladder code_runs_whichever_way_it_comes" says "a CPU ran old code",
        "carrick-ladder a_cut_mappings_code_is_published" says "a CPU doesn't run what is in page 1"]
        only_on "aarch64";
    /// A mapping goes to another place, a block at a time, and a thread that touches a page meanwhile doesn't wait for it.
    ATouchMeetsAMove => [
        "carrick-ladder rows::a_touch_beside_a_move" says "it met a move",
        "carrick-ladder moves::a_touch_at_any_look_of_a_move" says "it met a move"];
    /// It keeps the list from its first page to its last, so a touch of any other page waits for all of that.
    AMoveKeepsTheList => ["carrick-ladder rows::a_touch_beside_a_move"
        says "steps that a touch has to wait for"];
    /// A mapping has moved, and a CPU still writes at the old place.
    AMoveForgetsTheFlush => ["carrick-ladder rows::a_moved_page_is_gone_everywhere"
        says "a right was still there"];
    /// The last page of a step stays where it was.
    AMoveLosesTheLastPage => [
        "carrick-ladder rows::a_child_keeps_what_its_parent_moves" says "what a move has left",
        "carrick-ladder moves::random_moves_keep_every_byte" says "after step"];
    /// No page has an entry at its new place, so the program takes a fault for each.
    AMoveDropsTheEntries => ["carrick-ladder rows::a_move_costs_exactly_this"
        says "what move 0 costs"];
    /// Whole blocks could go as they are, and each of their pages goes by itself.
    AnEvenMoveGoesPageByPage => ["carrick-ladder rows::a_move_costs_exactly_this"
        says "what move 0 costs"];
    /// The first pages go to their new place, and then there is no memory for the rest.
    AMoveBeginsTooEarly => ["carrick-ladder moves::a_move_without_memory" says "of a move is another one"];
    /// Whoever moves a mapping is killed in the middle of it, and stops there. Its parent may have the same memory.
    AKillHalvesAMove => ["carrick-ladder moves::a_kill_leaves_no_half_moved_mapping"
        says "PAGE: a page table goes, and something is in it"];
    /// A long move lets go of the list in between, and never gives its CPU away while pages go.
    AMoveKeepsItsCpu => [
        "carrick-ladder a_long_change_gives_way_after_each_two_mib" says "how often it gives way: Moved"];
    /// The same while it makes everything ready.
    AMoveGetsReadyInOneGo => [
        "carrick-ladder a_long_change_gives_way_after_each_two_mib" says "how often it gives way: Moved"];
    /// All entries of a move go in one hold of the list, however long it is. So each thread of the program that touches a page waits for
    /// all of that.
    AMoveKeepsTheLock => ["carrick-ladder moves::no_hold_is_too_long" says "too many steps in one hold of a move"];
    /// The same for pages that are forgotten.
    AForgetKeepsTheLock => ["carrick-ladder moves::no_hold_is_too_long" says "too many steps in one hold of a forget"];
    /// The last mapping leaves a block with a page that no mapping reached any more. The block stays, and nobody ever needs it.
    AMoveLeavesItsBlocks => ["carrick-ladder moves::a_block_that_nobody_reaches_goes"
        says "in use after the last mapping has gone"];
    /// The same when it has found no memory, and takes back what it has brought.
    GivingUpKeepsItsCpu => ["carrick-ladder moves::a_long_move_that_gives_up_gives_way"
        says "how often a move gives way while it gives up"];
    /// It's killed before the first page has moved, and moves them all the same.
    AMoveIsDeaf => ["carrick-ladder moves::a_kill_leaves_no_half_moved_mapping"
        says "no kill came in time"];
    /// It finds no memory, and what it has brought to the new place stays there, though nothing is in it.
    GivingUpLeavesItsBlocks => ["carrick-ladder moves::a_move_that_gives_up_leaves_no_block"
        says "in use after a move without memory"];
    /// The first block that a mapping leaves is the last that it comes to, and goes when it's empty in between.
    ABlockGoesBeforeItsPagesCome => ["carrick-ladder rows::a_move_to_the_next_pages"
        says "PAGE: nobody has touched this block"];
    /// The old mapping has gone, and nobody knows yet that the new one is in the same block.
    ABlockGoesWithTheOldMapping => ["carrick-ladder rows::a_move_to_the_next_pages"
        says "PAGE: a page table goes, and something is in it"];
    /// There was no memory to take an old page out of a list that a child has too. A mapping that comes there, or gets longer up
    /// to there, shows it again.
    AMoveMeetsWhatWasThere => ["carrick-ladder moves::nothing_old_is_seen_again" says "after a move"];
    AGrownPartIsOld => ["carrick-ladder moves::nothing_old_is_seen_again" says "in a mapping that got longer"];
    /// A page fault over an object skips the planted wait gate, so stumble and kills can't stop there.
    AnObjectPageNeverWaits => [
        "carrick-ladder objects::pauses::an_object_page_waits_without_the_layout" says "object page wait",
        "carrick-ladder a_kill_ends_file_and_page_waits" says "one_position has no object-page waits"];
    /// A leaving thread's wait on `Space::change` still ends on its kill instead of staying until
    /// the in-progress change finishes.
    LeavingWaitsEndOnKill => [
        "carrick-ladder robust::a_killed_owner_with_private_lock_first_beside_a_fork"
            says "who has gone on while child is mid-fork: PrivateLockFirst",
        "carrick-ladder robust::a_killed_owner_ends_with_many_siblings"
            says "the forks had to finish through all five stops while the killed owner waited"];
    /// Waiting for an object page keeps list and page-table frames pinned instead of giving back all cached supplies.
    APageWaitKeepsSupplies => [
        "carrick-ladder objects::pauses::an_object_page_wait_keeps_no_supplies"
            says "kept 4 frames pinned while parked"];
    /// Waiting for an object page uses `Until::default()` and ignores fatal signals like SIGQUIT.
    APageWaitIsDeafToSignals => [
        "carrick-guest-linux paths::tests::a_fatal_signal_ends_a_page_wait"
            says "signal did not end the wait"];
    /// A private page of a file that was already copied to RAM is still reported as the file's own page.
    ACopiedFilePageIsStillTheFiles => [
        "carrick-ladder futexes::a_copied_file_page_answers_efault_when_read_only"
            says "written private file page made read-only answers EFAULT"];
    /// Asking another CPU to empty its pocket forgets to send `Arch::wake`, so an idle holder sleeps on.
    NobodyWakesPocketHolder => [
        "carrick-kernel model::memory::many::a_pocket_holder_that_is_idle"
            says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::a_pocket_holder_that_is_idle"
            says "a thread sleeps for ever"];
    /// Whoever wants memory asks all CPUs for their pockets, and wakes only those that run a program.
    OnlyABusyCpuIsWoken => [
        "carrick-kernel model::memory::many::a_pocket_holder_that_is_idle"
            says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::a_pocket_holder_that_is_idle"
            says "a thread sleeps for ever",
        "carrick-kernel model::pockets::many::all_sleep_and_a_question_is_out"
            says "a thread sleeps for ever",
        "carrick-kernel model::pockets::ships::all_sleep_and_a_question_is_out"
            says "a thread sleeps for ever"];
    /// Memory is short, and a page that comes back stays with its CPU all the same. Whoever wants it has to wake that CPU, each time.
    TheLastPageBeginsAPocket => ["carrick-ladder a_page_begins_no_pocket_while_memory_is_short"
        says "a CPU keeps one of the last pages"];
    /// Each CPU has a pocket, however little memory there is. So most of a small machine's memory may lie in pockets.
    ASmallMachineHasPockets => ["carrick-ladder a_pocket_is_a_small_part_of_the_memory" says "a machine with"];
    /// Whoever counts what is free doesn't wait for the CPUs that have some in their pockets.
    CountsBesidePockets => ["carrick-ladder what_is_in_a_pocket_counts_as_free" says "a page in a pocket isn't counted"];
    /// A pocket refill ignores waiters in `free.line` and takes frames out from under them.
    RefillWhileLineWaits => [
        "carrick-kernel model::memory::many::a_refill_beside_a_line"
            says "no memory, and a refill passed the line",
        "carrick-kernel model::memory::ships::a_refill_beside_a_line"
            says "no memory, and a refill passed the line",
        "carrick-kernel model::pieces::many::a_pocket_begins_beside_a_line"
            says "a thread sleeps for ever",
        "carrick-kernel model::pieces::ships::a_pocket_begins_beside_a_line"
            says "a thread sleeps for ever"];
    /// A pocket refill ignores `free.looking` and refills while another CPU looks for unused pages.
    RefillWhileLooking => [
        "carrick-kernel model::memory::many::a_refill_beside_a_look"
            says "PAGE: a pocket appeared while looking for unused pages",
        "carrick-kernel model::memory::ships::a_refill_beside_a_look"
            says "PAGE: a pocket appeared while looking for unused pages"];
    /// The same where a CPU's list has become empty, and only there: a pocket begins while somebody stands in line. Whoever is second waits for it,
    /// and nobody asks for it.
    APocketBeginsBesideALine => [
        "carrick-kernel model::pieces::many::a_pocket_begins_beside_a_line"
            says "a thread sleeps for ever",
        "carrick-kernel model::pieces::ships::a_pocket_begins_beside_a_line"
            says "a thread sleeps for ever"];
    /// The same while somebody looks for unused pages, who has asked for all pockets already.
    APocketBeginsBesideALook => [
        "carrick-kernel model::pieces::many::a_pocket_begins_beside_a_line"
            says "PAGE: a pocket appeared while looking for unused pages",
        "carrick-kernel model::pieces::ships::a_pocket_begins_beside_a_line"
            says "PAGE: a pocket appeared while looking for unused pages"];
    /// A pocket refill that finds nothing drops its `may_allocate` answer, so the fallback asks twice.
    PocketRefillAsksMayAllocateTwice => [
        "carrick-ladder a_pocket_refill_asks_may_allocate_once"
            says "a refill that found nothing asked may_allocate twice"];
    /// `take_or_with` empties this CPU's own pocket before its first try on `free.runs`.
    OwnPocketEmptiedBeforeFirstTry => [
        "carrick-ladder own_pocket_stays_on_multi_page_request"
            says "own pocket was emptied before the first try"];
    /// `take_or_with` skips emptying this CPU's own pocket after its first try fails, so it asks itself.
    OwnPocketNotEmptiedBeforeWait => [
        "carrick-kernel model::memory::many::own_pocket_is_emptied_before_wait"
            says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::own_pocket_is_emptied_before_wait"
            says "a thread sleeps for ever"];
    /// `empty_pocket` leaves this CPU's bit set in `asks_pocket`, so a second round never wakes it.
    AsksPocketStaysSet => [
        "carrick-kernel model::memory::many::two_rounds_ask_the_same_pocket"
            says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::two_rounds_ask_the_same_pocket"
            says "a thread sleeps for ever"];
    /// `empty_pocket` leaves this CPU's bit set in `FreeFrames::pockets`, and never answers again.
    /// So whoever comes next waits for it for ever.
    PocketsBitStaysSet => [
        "carrick-kernel model::memory::many::two_in_line_for_one_page"
            says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::two_in_line_for_one_page"
            says "a thread sleeps for ever"];
    /// `Pocket::fill` marks reused frames as untouched, skipping the poison check and zeroing.
    PocketForgetsUsed => [
        "carrick-ladder pocket_used_pages_are_zeroed"
            says "PAGE: a pocket page called untouched is not zero"];
    /// A page that comes back goes into the pocket of a CPU that has no bit for it, so nobody asks for it.
    APageGoesInUnmarked => [
        "carrick-kernel model::pockets::many::a_program_ends_into_a_pocket"
            says "no memory, and a program's pages have come back",
        "carrick-kernel model::pockets::ships::a_program_ends_into_a_pocket"
            says "no memory, and a program's pages have come back"];
    /// The same for a piece of the heap.
    APieceGoesInUnmarked => [
        "carrick-kernel model::pieces::many::a_cpu_without_a_bit_keeps_no_piece"
            says "no memory, and a CPU kept both halves of a page",
        "carrick-kernel model::pieces::ships::a_cpu_without_a_bit_keeps_no_piece"
            says "no memory, and a CPU kept both halves of a page"];
    /// No CPU ever keeps a piece. So each one takes the kernel's lock twice.
    EachPieceGoesToAll => [
        "carrick-ladder holds::whoever_goes_by_the_limit_on_open_files_takes_no_lock_for_it"
            says "how often `open` takes the kernel's lock"];
    /// The heap goes over all pieces of a page that goes, and says nothing of it. So no test sees how long an answer holds the lock.
    NobodyCountsAPageThatGoes => ["carrick-ladder an_answer_is_a_short_hold"
        says "steps in one hold of an answer"];
    /// Holds that move free pages say nothing of how much they do. So no test sees how long a refill has the lock.
    NobodyCountsFreePages => ["carrick-ladder a_hold_that_moves_free_pages_is_short"
        says "steps in a hold that fills a pocket"];
    /// Two free halves become one run, and that counts for nothing. So the end of a pocket looks shorter than it is.
    AJoinIsNoStep => ["carrick-ladder a_hold_that_moves_free_pages_is_short"
        says "steps in a hold that empties a pocket of neighbours"];
    /// A pocket takes every piece that comes back on its CPU. All of them go back in one hold some day, and everybody else waits for that.
    APocketOfPiecesIsNeverFull => ["carrick-ladder a_pocket_keeps_16_pieces_of_a_size"
        says "holds for 41 pieces that come back"];
    /// Each piece that finds the pocket full goes to the heap by itself, in a hold of its own.
    AFullPocketTakesNoPiece => ["carrick-ladder a_pocket_keeps_16_pieces_of_a_size"
        says "holds for 41 pieces that come back"];
    /// A full pocket gives all of its pieces back. So the next ones that its CPU wants come from the heap again.
    AFullPocketGivesAllPieces => ["carrick-ladder a_pocket_keeps_16_pieces_of_a_size"
        says "holds for 41 pieces that come back"];
    /// A CPU with a pocket says too that something is on its way. So each drain ends with a hold that nobody needs.
    APocketsCpuGivesToo => [
        "carrick-ladder holds::whoever_goes_by_the_limit_on_open_files_takes_no_lock_for_it"
            says "how often `open` takes the kernel's lock"];
    /// A CPU takes back the bit of its pocket while its list still has a page. Whoever has asked it hears that there is no memory.
    TheBitGoesBeforeTheList => [
        "carrick-kernel model::marked::many::a_page_is_on_the_list_of_a_cpu_with_a_pocket"
            says "no memory, and a page was on its way",
        "carrick-kernel model::marked::ships::a_page_is_on_the_list_of_a_cpu_with_a_pocket"
            says "no memory, and a page was on its way"];
    /// A list has only one owner now, so a page that was left behind there can come back. Its CPU has a pocket, and tells nobody.
    APocketsCpuHidesAList => [
        "carrick-kernel model::marked::many::a_list_becomes_alone_on_a_cpu_with_a_pocket"
            says "no memory, and a list had become alone",
        "carrick-kernel model::marked::ships::a_list_becomes_alone_on_a_cpu_with_a_pocket"
            says "no memory, and a list had become alone"];
    /// Only pieces of the heap stay with their CPU. So each byte through an empty pipe waits twice for whoever has the kernel's lock.
    NoPageStaysWithItsCpu => ["carrick-ladder holds::a_byte_through_a_pipe_takes_no_lock_for_its_page"
        says "how often a byte takes the kernel's lock"];
    /// A refill takes only neighbours. So it goes on to new memory while used pages lie about one by one, and the host has to find more and more.
    ARefillWantsNeighbours => ["carrick-ladder a_refill_takes_used_pages_first"
        says "pages that somebody has had"];
    /// A refill brought two pages, and the CPU gets no bit for the one that stays. So nobody asks for that page.
    ARefillOfTwoIsntNoted => ["carrick-ladder a_refill_of_two_pages_is_noted"
        says "one page stays, and nobody would ask for it"];
    /// A CPU has said that a page is on its way there. Then it fetches some for its pocket, and never says that the first one is back.
    ARefillHidesTheList => [
        "carrick-kernel model::marked::many::a_refill_with_something_on_the_list"
            says "a thread sleeps for ever",
        "carrick-kernel model::marked::ships::a_refill_with_something_on_the_list"
            says "a thread sleeps for ever"];
    /// A CPU with a pocket goes to sleep, and something is still on its list. Nobody notices, because only `gives` is looked at.
    OnlyTheBitSaysWhatIsOnItsWay => ["carrick-ladder a_cpu_with_a_pocket_has_nothing_on_its_way"
        says "and should stop with"];
    /// Whoever finds no memory uses the stack down to 10.5 KiB to empty the pocket. That's more than a call may need, and less than the kernel
    /// stops at.
    APocketNeedsMuchStack => ["carrick-ladder memory_may_run_out_anywhere" says "fresh at Execve: a thread used"];
    /// A CPU has a pocket again as soon as it looks at what others want. So whoever wants a long run asks it each time, though it has let go of
    /// nothing.
    EachLookBeginsAPocket => ["carrick-ladder a_long_wish_asks_each_busy_cpu_once" says "questions, and the CPU was busy"];
    /// A CPU says that its pocket is empty, and gives the pieces back only then. A page may come of them that nobody waits for.
    PagesGoBeforePieces => [
        "carrick-kernel model::pieces::many::two_pockets_have_pieces_of_one_page"
            says "no memory, and two pockets had a page",
        "carrick-kernel model::pieces::ships::two_pockets_have_pieces_of_one_page"
            says "no memory, and two pockets had a page"];
    /// A CPU gives its pocket back, and not what is on its list. That may be the last piece of a page.
    AnAnswerLeavesItsList => [
        "carrick-kernel model::pieces::many::a_piece_is_on_the_list_as_its_cpu_answers"
            says "PAGE: a CPU says that its pocket is empty, and something is on its list",
        "carrick-kernel model::pieces::ships::a_piece_is_on_the_list_as_its_cpu_answers"
            says "PAGE: a CPU says that its pocket is empty, and something is on its list",
        "carrick-kernel model::pockets::many::a_page_comes_back_after_the_answer"
            says "PAGE: a CPU says that its pocket is empty, and something is on its list",
        "carrick-kernel model::pockets::ships::a_page_comes_back_after_the_answer"
            says "PAGE: a CPU says that its pocket is empty, and something is on its list",
        "carrick-kernel model::pockets::many::two_in_line_while_pages_come_back"
            says "PAGE: a CPU says that its pocket is empty, and something is on its list",
        "carrick-kernel model::pockets::ships::two_in_line_while_pages_come_back"
            says "PAGE: a CPU says that its pocket is empty, and something is on its list"];
    /// A CPU gives its pocket back, and a piece that comes back meanwhile goes in again.
    AShutPocketTakesPieces => [
        "carrick-kernel model::pieces::many::a_piece_is_on_the_list_as_its_cpu_answers"
            says "PAGE: a CPU says that its pocket is empty, and something is in it",
        "carrick-kernel model::pieces::ships::a_piece_is_on_the_list_as_its_cpu_answers"
            says "PAGE: a CPU says that its pocket is empty, and something is in it"];
    /// A full pocket gives half of itself back and says that it's empty.
    AFullPocketSaysItsEmpty => [
        "carrick-kernel model::pockets::many::a_full_pocket_gives_half_after_the_question"
            says "no memory, and the lower half of a pocket had it",
        "carrick-kernel model::pockets::ships::a_full_pocket_gives_half_after_the_question"
            says "no memory, and the lower half of a pocket had it"];
    /// A page goes into a pocket, and the table still says that nobody has it.
    APocketPageHasNoOwner => ["carrick-ladder a_page_comes_back_into_a_pocket" says "PAGE: a frame got lost"];
    /// A page that somebody has written to comes out of a pocket as a new one.
    APageComesBackUntouched => ["carrick-ladder a_page_comes_back_into_a_pocket"
        says "PAGE: a pocket page called untouched is not zero"];
    /// `take_or` looks for unused pages before waiting for other CPUs' pockets to empty.
    LooksUnusedBeforePockets => [
        "carrick-kernel model::memory::many::unused_pages_stay_until_pockets_are_empty"
            says "unused pages were taken back while pockets held free frames",
        "carrick-kernel model::memory::ships::unused_pages_stay_until_pockets_are_empty"
            says "unused pages were taken back while pockets held free frames"];
    /// A new page table is none of a program's memory. One with few pages, each far from the next, seems small.
    ATableIsntCounted => ["carrick-ladder a_container_knows_how_much_it_uses" says "ten pages and the tables for them"];
    /// Page tables go, and count for their program all the same.
    ATableThatWentCounts => ["carrick-ladder a_container_knows_how_much_it_uses" says "the pages and their tables are gone"];
    /// Only what a program can reach without a fault counts. Then pages without rights seem to be gone, and so do those that only a child has.
    OnlyWhatHasAnEntryIsHeld => ["carrick-ladder a_page_counts_until_its_frame_comes_back" says "pages with other rights"];
    /// A child begins with what its parent has, and nobody tells it how much that is.
    AChildHoldsNothing => ["carrick-ladder a_container_knows_how_much_it_uses" says "children that have what their parent has"];
    /// A list of pages lies in a frame of its own, and that counts for nobody.
    AListsFrameIsntHeld => ["carrick-ladder a_container_knows_how_much_it_uses" says "ten pages and the tables for them"];
    /// A program reads a file's page in the image, and that counts as memory. Its frame never comes back.
    AnImagesPageIsHeld => ["carrick-ladder uses::an_exec_brings_a_memory_that_counts" says "a list and two page tables, and no page of the image"];
    /// Somebody touches a page of shared memory, and it counts for whoever has touched it. So it's gone from the sum once nobody has that page
    /// mapped, though it still takes a frame, and ten children that touch it count for ten.
    SharedMemoryCountsForEach => ["carrick-ladder shared_memory_counts_once" says "shared memory that it has touched"];
    /// Nobody counts the pages of shared memory.
    AnObjectHoldsNothing => ["carrick-ladder shared_memory_counts_once" says "shared memory that it has touched"];
    /// Shared memory has lists of its own, and those count for nobody.
    AnObjectForgetsItsLists => ["carrick-ladder shared_memory_counts_once" says "a page in each part of it"];
    /// A fork writes down how many pages a list names, but not how many of them are shared memory.
    AListForgetsSharedMemory => ["carrick-ladder shared_memory_counts_once" says "a memory is as large as before"];
    /// Pages come into a list, and the next fork goes by what somebody counted there before.
    AListKnowsAnOldNumber => ["carrick-ladder rows::a_move_costs_exactly_this" says "PAGE: a list names other pages than its space knows"];
    /// Whoever adds up what a container uses looks at one memory, and not at the others.
    OnlyTheNewestIsAsked => ["carrick-ladder a_container_knows_how_much_it_uses" says "children that have what their parent has"];
    /// The walk goes from the oldest memory to the newest. So it meets those that come meanwhile, and may never end.
    AWalkGoesToTheNewest => ["carrick-ladder sums::a_walk_meets_nobody_who_comes_later" says "it was made after the walk began"];
    /// A fork closes a block that the child doesn't get, and keeps the number of pages from before somebody brought some beside others.
    AClosedBlockKeepsItsNumber => ["carrick-ladder forgets::what_stays_behind_still_counts"
        says "PAGE: a list names other pages than its space knows"];
    /// A second walk over all memories adds to what the first one has found.
    AWalkGoesOnWithAnOldSum => ["carrick-ladder a_container_knows_how_much_it_uses" says "nobody has touched a page yet",
        "carrick-ladder uses::a_lent_memory_counts_once" says "the other program has gone"];
    /// A program gets a new memory, and that counts for no container.
    ANewMemoryIsNobodys => ["carrick-ladder a_container_knows_how_much_it_uses" says "a stack and the first table",
        "carrick-ladder uses::an_exec_brings_a_memory_that_counts" says "the other program has a memory"];
    /// Something of which a container may have only so many has gone, and still counts. Then there is never room for another one.
    OneOfThemStaysCounted => ["carrick-ladder a_container_watches_so_many_things" says "there is room again"];
    /// A program may have only so many small things in its purse, and gets one more.
    APurseHasNoLimit => ["carrick-ladder a_program_has_so_many_operations" says "one too many"];
    /// The parts of all its things together may be as many as anybody likes.
    PartsHaveNoLimit => ["carrick-ladder a_programs_pieces_have_a_limit_too" says "one piece too many"];
    /// Something is refused for its parts, and counts as one of the things all the same.
    WhoIsRefusedForItsPartsCounts => ["carrick-ladder a_programs_pieces_have_a_limit_too" says "whoever was refused left something behind"];
    /// A thing without parts comes to an owner that has things with parts. It's refused for parts that it doesn't bring.
    WhoBringsNoPartsAsksForThem => ["carrick-ladder whoever_brings_no_parts_has_no_limit_there" says "one without parts is refused"];
    /// Something goes, and its parts count for good.
    PartsStayCounted => ["carrick-ladder a_programs_pieces_have_a_limit_too" says "there is room again",
        "carrick-ladder a_list_counts_with_all_its_room" says "a purse has gone, and some parts still count there"];
    /// One of them has gone, and still counts there. Then there is never room for another one.
    AShareStaysCounted => ["carrick-ladder a_program_has_so_many_operations" says "there is room again"];
    /// A container may have one more, and two CPUs both see that. Each takes it.
    TwoGetTheLastOne => ["carrick-kernel model::lookouts::many::the_last_one_that_it_may_watch" says "so many have got the last one",
        "carrick-kernel model::lookouts::ships::the_last_one_that_it_may_watch" says "so many have got the last one",
        "carrick-kernel model::threads::many::the_last_place" says "so many have got the last place",
        "carrick-kernel model::threads::ships::the_last_place" says "so many have got the last place"];
    /// Each container may have so many threads and processes, and all of them are counted as one.
    AllContainersCountAsOne => ["carrick-ladder each_container_has_its_own_places" says "no room for Inside"];
    /// A pipe goes with all that's in it, and its container seems to hold that for ever.
    WhatIsHeldStaysCounted => ["carrick-ladder a_container_knows_how_much_it_uses" says "what somebody holds for it",
        "carrick-guest-linux pipe::tests::its_pages_count_for_its_container" says "the pipe has gone"];
    /// A thread leaves, and the page of its lock is there. But its space has no entry for it, so it wants memory for page tables first.
    AFarewellNeedsAnEntry => [
        "carrick-ladder robust::a_mark_takes_no_memory_if_the_page_is_there" says "a child without memory is killed, and the first one hears so",
        "carrick-ladder robust::a_killed_owner_marks_its_lock_beside_a_fork" says "who has gone on while child is mid-fork"];
    /// Memory runs out, and the largest program ends, though another container uses more with three smaller ones.
    TheLargestProgramEnds => [
        "carrick-ladder most::the_largest_of_the_largest_container_ends" says "three use more than one",
        "carrick-ladder ends::whoever_fills_pipes_uses_much" says "whoever asks goes on"];
    /// The container that uses the most has no program any more, only shared memory. So the picker says that nobody is left.
    ALargeSumOfNobodyEndsTheChoice => ["carrick-ladder most::a_container_without_programs_is_passed_over"
        says "the other container has a program"];
    /// Memory runs out, and the oldest program ends, however small it is.
    TheLastOneEnds => [
        "carrick-ladder most::the_largest_of_the_largest_container_ends" says "three use more than one",
        "carrick-ladder ends::both_that_share_their_pages_end" says "a child without memory is killed, and the first one hears so",
        "carrick-ladder ends::both_that_a_fork_left_with_pages_end" says "a child without memory is killed, and the first one hears so",
        "carrick-ladder a_largest_process_ends_for_a_childs_number" says "a child without memory is killed, and the first one hears so",
        "carrick-ladder most::a_shared_memory_is_one" says "100 pages are more than 60",
        "carrick-ladder whoever_wants_too_much_ends_and_not_its_parent" says "how: OutOfMemory"];
    /// A fork makes a memory and needs one more frame. That memory ends, which nobody hears, and the fork waits for ever.
    AHalfMadeMemoryEnds => ["carrick-ladder most::a_memory_that_is_half_made_stays" says "it's nobody's yet"];
    /// All programs of a memory were killed, and a larger one ends all the same.
    ThePickerPassesOverWhoGoesAnyway => ["carrick-ladder most::whoever_goes_anyway_comes_first" says "both have to go"];
    /// A memory ends, and whoever looks at the line doesn't see that. So the next one ends too, and one of the two would have been enough.
    NobodyWaitsForAnEnd => [
        "carrick-ladder ends::a_small_one_asks_and_a_large_one_ends" says "a child without memory is killed, and the first one hears so",
        "carrick-ladder an_end_waits_for_a_cpu_that_has_the_space" says "nobody waits for a CPU that has the space"];
    /// The last program of a memory closes, and nobody notes that its pages are on their way. The first in line stood there before that, so
    /// one more memory ends.
    ACloseForgetsWhatComes => ["carrick-kernel model::memory::many::a_cpu_still_has_the_space" says "no memory, and a space was on its way",
        "carrick-kernel model::memory::ships::a_cpu_still_has_the_space" says "no memory, and a space was on its way"];
    /// The space of a memory that ends never says that it has gone. So the line waits for ever.
    ASpaceStaysOpen => ["carrick-kernel model::memory::many::a_cpu_still_has_the_space" says "a memory goes, and a program of it hasn't closed",
        "carrick-kernel model::memory::ships::a_cpu_still_has_the_space" says "a memory goes, and a program of it hasn't closed",
        "carrick-ladder one_cpu_is_enough_for_an_end" says "a memory goes, and a program of it hasn't closed",
        "carrick-ladder one_ends_after_the_other" says "a memory goes, and a program of it hasn't closed",
        "carrick-ladder a_refused_program_finds_a_piece" says "a memory goes, and a program of it hasn't closed",
        "carrick-ladder a_refused_child_finds_a_piece" says "a memory goes, and a program of it hasn't closed"];
    /// No memory is left that could end, and nobody says so to the first in line.
    NobodySaysThatNobodyIsLeft => ["carrick-kernel model::memory::many::nobody_could_end" says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::nobody_could_end" says "a thread sleeps for ever"];
    /// The picker has found nobody who could end, and says so to the first in line. Whoever is the next one hears it too, without another look.
    NobodyIsLeftForAnybody => ["carrick-kernel model::memory::many::nobody_could_end_for_two" says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::nobody_could_end_for_two" says "a thread sleeps for ever"];
    /// The picker notes once more who gives something, and leaves out its own CPU. A memory that it has let go of last is there, and nobody waits for it.
    TheMarkForgetsItsOwnCpu => ["carrick-kernel model::memory::many::the_picker_has_the_last_count" says "a program ends, and memory was on its way",
        "carrick-kernel model::memory::ships::the_picker_has_the_last_count" says "a program ends, and memory was on its way"];
    /// The picker marks what it has chosen without another look. Meanwhile memory has come, so a program ends for nothing.
    TheMarkDoesntLookAgain => ["carrick-kernel model::memory::many::a_frame_comes_as_somebody_is_picked" says "a memory ends, and a frame was on its way",
        "carrick-kernel model::memory::ships::a_frame_comes_as_somebody_is_picked" says "a memory ends, and a frame was on its way"];
    /// A memory ends, though there are pages that only came along with others and that nobody has used.
    ThePickerDoesntLook => ["carrick-ladder most::unused_pages_go_before_a_memory_ends"
        says "a memory would end, and pages were there that nobody had used"];
    /// The picker has chosen, and goes by what the first in line noted before that. What came on its way since then isn't waited for.
    ThePickerGoesByOldNotes => ["carrick-kernel model::memory::many::a_frame_comes_as_somebody_is_picked" says "a memory ends, and a frame was on its way",
        "carrick-kernel model::memory::ships::a_frame_comes_as_somebody_is_picked" says "a memory ends, and a frame was on its way"];
    /// The picker has missed a memory whose program has just got it, and the one that this program had before has gone meanwhile. It doesn't look again.
    TheMarkForgetsWhoWent => ["carrick-kernel model::memory::ships::an_execve_ends_beside_the_choice" says "nobody is left, and a program lives"];
    /// Whoever needs a page and finds none is told so, as before there was a picker. So its program ends, however small it is.
    WhoeverAsksEnds => [
        "carrick-ladder ends::a_small_one_asks_and_a_large_one_ends"
        says "a child without memory is killed, and the first one hears so",
        "carrick-ladder ends::three_middle_ones_count_together" says "whoever asks goes on",
        "carrick-ladder one_program_ends_where_one_is_enough" says "how the parent ended",
        "carrick-ladder an_end_waits_for_the_stack_too" says "a stack was on its way back",
        "carrick-ladder ends::a_first_process_is_like_any_other" says "whoever asks goes on",
        "carrick-ladder a_parent_without_memory_for_the_number_ends_with_its_lender" says "with so many frames"];
    /// A mapping doesn't begin at the first page of its object, and a mark goes into the page that lies so many behind that one.
    ALookBeginsAtTheObjectsFirstPage => [
        "carrick-ladder robust::a_mark_takes_no_memory_if_the_page_is_there" says "a child without memory is killed, and the first one hears so",
        "carrick-ladder robust::the_next_owner_relinks_the_entry" says "lock B was never marked: its waiter sleeps for ever"];
    /// A memory ends, and its programs may no longer use what is there but has no entry. So a lock that somebody else waits for isn't marked.
    AMemoryThatEndsIsShut => ["carrick-ladder robust::a_refused_program_marks_what_is_there" says "a child without memory is killed, and the first one hears so"];
    /// A page or a list has as many owners as it may, and gets one more all the same.
    ACountHasNoLimit => [
        "carrick-guest-linux memory::tests::a_page_has_only_so_many_owners" says "who finds the page",
        "carrick-guest-linux memory::tests::a_list_of_ones_own_needs_room_for_its_owners" says "a write into a list that both have",
        "carrick-guest-linux memory::tests::a_list_has_only_so_many_owners" says "forks that are refused"];
    /// A page has no room for one more list. The new list goes, and what it has counted before that page stays counted.
    ARefusedListKeepsItsPages => [
        "carrick-guest-linux memory::tests::a_list_of_ones_own_needs_room_for_its_owners" says "how: OutOfMemory",
        "carrick-guest-linux memory::tests::a_list_has_only_so_many_owners" says "frames: 1"];
    /// A new mapping takes the place of a page that another program has in the same list. There is no room for a list of its own, and it
    /// goes on without.
    ARefusedListIsNoReason => ["carrick-guest-linux memory::tests::a_list_of_ones_own_needs_room_for_its_owners"
        says "PAGE: a new mapping has old pages"];
}
