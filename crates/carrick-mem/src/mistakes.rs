//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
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
    AFrameGoesInSilence => ["carrick-ladder the_last_count_on_a_frame_sees_what_the_others_did"
        says "Data race detected"] only_on "miri";
    TheLastOnAFrameLooksAtNothing => ["carrick-ladder the_last_count_on_a_frame_sees_what_the_others_did"
        says "Data race detected"] only_on "miri";
    /// Neighbouring frames begin anywhere, and not at a multiple of their size.
    RunNotAligned => ["carrick-ladder neighbouring_frames_or_no_memory" says "aren't aligned"];
    /// A buffer of the wanted length or none at all, even if there is memory for a shorter one.
    ABufferIsAllOrNothing => ["carrick-ladder a_stream_in_memory_that_is_all_in_pieces"
        says "the kernel opens the stream"];
    /// One side of a map may be two higher than the other.
    MapNotLevel => ["carrick-ladder collections_keep_what_they_hold" says "a map isn't level"];
    /// Some numbers count as taken, although one between them is free. So nobody gets that one.
    ARowHidesAGap => ["carrick-guest-linux descriptors::tests::each_number_is_the_lowest"
        says "the lowest from"];
    /// The search for a free number goes past each one that is taken, and every CPU waits meanwhile.
    EachNumberIsLookedAt => [
        "carrick-guest-linux descriptors::tests::no_hold_is_long" says "too many steps",
        "carrick-ladder a_full_table_holds_nobody_up" says "LOCK: too many steps in one hold"];
    /// Something has changed at the end of a way into a map, and only the last entry before it hears of that.
    TheWayUpEndsEarly => ["carrick-ladder a_map_keeps_its_order" says "a map isn't level"];
    /// What was between an entry and the one that goes on top of it is lost.
    ATurnLosesASide => ["carrick-ladder a_map_keeps_its_order" says "a map isn't what it should be"];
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
    PlacesGoBeforeTheFlush => ["carrick-ladder stacks_go_while_others_come" says "there is a stack at place"];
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
    /// An object ends where its last `Ref` is dropped, whatever lock is held there.
    ADropEndsItAtOnce => ["carrick-ladder a_ref_dropped_under_a_lock" says "it ended under the lock"];
    /// An entry of a map doesn't look again at what is below it, once that has changed.
    AnEntryForgetsWhatIsBelow => ["carrick-ladder rows::a_mapping_is_cut_anywhere"
        says "a map's entry is wrong about what is below it"];
    /// Both parts of a mapping that was cut have the pages of the first.
    ///
    /// So an entry and its set don't agree on a page any more. Two places look at that, `Space::frame_of` and
    /// `Tables::change`, each with a sentence of its own. The test takes other random steps in each run, and they decide
    /// which place comes first, also on a single CPU. Both sentences begin like this.
    BothPartsBeginAtTheFirst => ["carrick-ladder rows::a_mapping_is_cut_anywhere" says "PAGE: an entry "];
    /// A part of a mapping may be run. The CPUs are told of the pages at the mapping's old beginning.
    ACutPublishesOtherPages => ["carrick-ladder a_cut_mappings_code_is_published"
        says "a CPU doesn't run what is in page"];
    /// A hole is cut into a mapping, and what is behind it is gone too.
    ACutLosesWhatIsBehind => ["carrick-ladder rows::a_mapping_is_cut_anywhere"
        says "what the space says of"];
    /// A mapping goes in another's place. The old one is gone before there is memory for the new one.
    MapTakesOutFirst => ["carrick-ladder a_map_that_fails_changes_nothing" says "it did half of it"];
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
    /// A child has its parent's mappings, and none of the pages.
    ChildGetsEmptyPages => ["carrick-ladder rows::a_child_sees_what_was_there"
        says "what the child has in page 0"];
    /// Whoever writes to a page never looks whether others have it too.
    NobodyCounts => ["carrick-ladder rows::both_write_and_neither_sees_it"
        says "one of them sees what the other wrote"];
    /// The last one that has a page copies it, for nobody.
    LastHolderCopies => [
        "carrick-ladder rows::the_last_one_keeps_the_page" says "it was the last one's",
        "carrick-ladder a_fork_costs_exactly_this" says "copies too many, where 0 pages can cost one"];
    /// Nobody asks whether a piece of the heap may be taken. So no test ever tries what happens without one.
    APieceComesUnasked => ["carrick-ladder whatever_is_taken_has_a_place"
        says "something was taken, and nobody had asked"];
    /// Every repair takes a frame before anybody has looked whether it needs one, and most give it back.
    AFrameJustInCase => ["carrick-ladder rows::whoever_writes_first_copies"
        says "ParentFirst: frames, unused ones, copies"];
    /// A frame that was taken for nothing looks like one that was needed.
    UnusedIsntCounted => ["carrick-ladder rows::whoever_writes_first_copies"
        says "ParentBetween: frames, unused ones, copies"];
    /// Whoever writes to a shared page gets only a part of it.
    ACopyIsHalfAPage => ["carrick-ladder rows::both_write_and_neither_sees_it" says "bytes of page 0 got lost"];
    /// Whoever keeps its page may write to it again, and the CPUs aren't told.
    RaisedRightDoesntFlush => ["carrick-ladder rows::the_last_one_keeps_the_page"
        says "a fault that never ends"];
    /// A mapping gets the right to write, and so does the entry of a page that others have too.
    ProtectOpensSharedPages => ["carrick-ladder rows::a_right_never_opens_a_shared_page"
        says "a right opened somebody else's page"];
    /// The same for a mapping that had no rights at all.
    ShowOpensSharedPages => ["carrick-ladder rows::a_right_never_opens_a_shared_page"
        says "a right opened somebody else's page"];
    /// A mapping gets rights in a child that has no page tables there yet, and the kernel counts on them.
    AMappingHasItsTables => ["carrick-ladder rows::a_child_opens_what_it_never_touched"
        says "every table was made"];
    /// Nobody has touched anything in a mapping, so a fork finds nothing to copy and gives the child the same set.
    AnUntouchedSetGoesToBoth => ["carrick-ladder rows::a_child_touches_what_its_parent_never_had"
            says "one of them sees what the other wrote",
        "carrick-ladder rows::parent_and_child_touch_a_new_page_at_once"
            says "one of them sees what the other wrote"];
    /// A fork lets go of the mappings while the CPUs flush, and takes them again to share the pages.
    AForkFlushesAlone => ["carrick-ladder rows::a_touch_waits_for_a_fork"
        says "a touch begins when a fork is about to flush"];
    /// Each part of a mapping that was cut gets a copy of all its pages.
    ForkCopiesASetTwice => ["carrick-ladder rows::a_cut_mapping_forks_its_pages_once"
        says "frames for a set in three parts"];
    /// An entry stays as it is, and the CPUs flush it all the same.
    WhatStaysIsFlushed => [
        "carrick-ladder rows::each_step_costs_what_it_must" says "a second fork",
        "carrick-ladder the_first_child" says "first_child on 1 CPUs"];
    /// Nobody may write to any page any more, and only then there is no memory for the new space.
    ForkLowersFirst => ["carrick-ladder a_fork_without_memory_leaves_the_parent"
        says "the parent lost a right"];
    /// Somebody is killed while it forks, and goes on to the last page.
    AForkIsDeaf => ["carrick-ladder a_kill_ends_a_fork_within_a_turn" says "a fork went on"];
    /// The old page's entry has gone, and only then there is no memory for the new page.
    BreakTakesOutFirst => ["carrick-ladder a_repair_without_memory_changes_nothing" says "a page went"];
    /// A block has its frame, and only then there is no memory for its place in the list. So the frame goes back, and nobody
    /// counts it as unused.
    ABlocksFrameComesFirst => ["carrick-ladder a_first_touch_without_memory_changes_nothing"
        says "all that was taken for it is unused"];
    /// The CPUs still have the old code of the frame that a copied page gets.
    CopiedCodeNotPublished => ["carrick-ladder a_copied_page_runs_its_own_code"
        says "it runs other code"];
    /// The same for a page that nobody has touched. A program that runs its zeros runs what was in the frame before.
    ZerosNotPublished => ["carrick-ladder a_new_page_runs_no_old_code"
        says "it runs what was in the frame before"];
    /// No CPU hears that it may not write any more, because the page has two owners now.
    ForkDoesntFlush => ["carrick-ladder rows::a_fork_beside_a_writer"
        says "the child sees what came after the fork"];
    /// Two threads fork at once. The second finds nothing to flush, and doesn't wait until the first has.
    ForksGoTogether => ["carrick-ladder rows::two_forks_of_one_space"
        says "a thread writes to a page that its child has"];
    /// Whoever repairs a page only keeps the mappings from changing, and not the other repairs.
    BreaksBesideAnother => ["carrick-ladder rows::two_cpus_break_one_page"
        says "copies of one page"];
    /// A page is another one from now on, and the CPUs aren't told. Whoever wrote to it finds out first, because its own
    /// CPU goes on refusing.
    BreakDoesntFlush => ["carrick-ladder rows::a_reader_never_sees_the_old_page"
        says "a fault that never ends"];
    /// Somebody lets go of a page before every CPU has flushed it. So the other owner takes it for its own.
    CountGoesBeforeTheFlush => ["carrick-ladder rows::an_old_page_goes_after_the_flush"
        says "the parent reads what its child wrote"];
    /// The kernel repairs a page for its own copy, and lets go of the mappings before the bytes are there.
    RepairLetsGoBeforeTheBytes => ["carrick-ladder rows::a_fork_beside_a_copy"
        says "copies of two pages"];
    /// Whoever sees that it is the last one with a page doesn't look what the others did with it.
    TheLastOwnerDoesntLook => ["carrick-ladder the_last_owner_sees_what_the_others_did"
        says "Data race detected"] only_on "miri";
    /// Whoever writes to a shared page gets a copy, and never lets go of the old one.
    ACopyKeepsTheOldPage => [
        "carrick-ladder rows::a_fork_gives_back_every_frame"
            says "a frame stayed behind",
        "carrick-ladder nothing_is_left_after_two_thousand_children"
            says "what a process has after 1000 children",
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
        "carrick-ladder rows::a_right_goes_everywhere" says "a right was still there",
        "carrick-ladder rows::an_unmapped_page_is_gone_everywhere" says "a right was still there",
        "carrick-ladder rows::a_mapping_takes_anothers_place" says "a page of before"];
    /// The pages go back first, and the CPUs hear of it after that. Until then a copy writes to somebody else's memory.
    PagesGoBeforeTheFlush => [
        "carrick-ladder unmap_beside_a_copy" says "a copy writes to a page that goes back",
        "carrick-ladder rows::unmap_beside_a_copy" says "a copy writes to a page that goes back"];
    /// A CPU that remembers the page without the new right goes on refusing.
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
    /// Bytes that nobody changes begin again with each page that the kernel fills itself.
    BytesStartOver => ["carrick-ladder rows::bytes_that_nobody_may_change" says "other bytes"];
    /// A copy that was stopped goes on, and writes to its beginning once more.
    CopyStartsAgain => ["carrick-ladder a_copy_carries_on_where_it_stopped" says "it went on somewhere else"];
    /// A CPU still has the page's old code when the new code may run.
    CodeNotPublished => ["carrick-ladder code_runs_once_it_may" says "a CPU ran old code"]
        only_on "aarch64";
    /// The same for a page that may be run from the start, or whose rights had all gone.
    ShownCodeNotPublished => ["carrick-ladder code_runs_whichever_way_it_comes" says "a CPU ran old code"]
        only_on "aarch64";
}
