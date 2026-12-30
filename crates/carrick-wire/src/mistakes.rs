//! What can go wrong in this crate, and who notices.
crate::mistakes! {
    /// The host reads a request and doesn't care what else is in its slot.
    SpareWordPasses => ["carrick-wire every_malformed_slot_is_refused" says "a spare word passes"];
    /// The kernel names the stretch behind the one that it means. That one comes, and the program's own pages one after the other.
    TheNextStretchIsMeant => ["carrick-ladder objects::soon::a_file_that_is_read_twice_is_wanted_once"
        says "the head of a file"];
    /// A request may name more than the host does in one go.
    AnyLengthPasses => ["carrick-wire every_malformed_slot_is_refused" says "in piece 12 passes"];
    /// The kernel asks for more than its ring holds. The host would write past the ring.
    MoreRoomThanTheRing => ["carrick-wire every_malformed_slot_is_refused" says "0x6 in piece 4 passes"];
    /// The kernel asks for no bytes at all, and the host has nothing that it could answer with.
    NoRoomIsAsked => ["carrick-wire every_malformed_slot_is_refused" says "0x0 in piece 4 passes"];
    /// The other side claims to have sent more than there are slots, and is believed.
    TailTooFarPasses => ["carrick-wire a_ring_that_makes_no_sense_is_refused" says "waiting after"];
    /// The other side sends a slot that isn't there.
    NoSuchSlotPasses => ["carrick-wire a_ring_that_makes_no_sense_is_refused" says "there is no slot"];
    /// The host answers with an error that the kernel doesn't know, and it counts as none.
    UnknownErrorPasses => ["carrick-wire a_reply_says_how_much_and_why" says "is known"];
    /// An aligned word is copied out byte by byte, so half of it can be new and half old.
    WordsInPieces => ["carrick-wire an_aligned_word_never_arrives_in_pieces" says "a word in pieces"];

    /// The kernel copies the seed, and leaves it where the loader put it.
    SeedStays => ["carrick-ladder on_carrick::no_old_key_is_left"
        says "the seed is still at"];
    /// Nothing is ever refused where it could be, so whoever tries every place tries none.
    StumblesNowhere => [
        "carrick-ladder memory_may_run_out_anywhere" says "again at Clone: it has no place where memory may run out",
        "carrick-ladder every_wait_may_take_a_while" says "has no place where a wait may take a while"];
    /// Whatever a thread has taken since its errand began counts as taken for the page that it needs now.
    APageBeginsWithItsErrand => [
        "carrick-ladder a_handlers_frame_may_lack_either_page" says "things had come for a page"];
    /// The next page that a thread needs begins with the unused frames of the one before it.
    UnusedCountsForTheNextPage => [
        "carrick-ladder an_unused_frame_counts_for_its_own_page" says "the second page alone"];
    /// The kernel never finds the places of a program again. So whoever tries them one after another tries only a launch's.
    OnlyLaunchesStumble => [
        "carrick-ladder memory_may_run_out_anywhere" says "again at Clone: it got there, and nothing has happened",
        "carrick-ladder every_wait_may_take_a_while" says "it got there, and nothing has happened",
        "carrick-ladder each_wait_of_threads_may_take_a_while" says "it got there, and nothing has happened",
        "carrick-ladder another_thread_ends_an_exec_at_its_waits" says "it got there, and nothing has happened"];
    /// A thread has another name in each launch. So whoever tries the places of an earlier one never gets there.
    NamesOfTheFirstLaunch => [
        "carrick-ladder memory_may_run_out_anywhere" says "runs of all programs never got to their place",
        "carrick-ladder every_wait_may_take_a_while" says "runs of all programs never got to their place"];

    /// A refusal by an old entry is no errand, and what it came to stays on the list. The next errand has the same name and may have no such
    /// place, so a run that is sent there misses it.
    ARefusalsPlacesStay => ["carrick-ladder threads::an_old_entry_moves_no_name" says "the names of its places with waits"];
    /// The same, but the table of kinds goes on naming it. A test picks its places from there.
    AKindKeepsWhatIsTakenBack => ["carrick-ladder threads::an_old_entry_moves_no_name" says "the kinds of its places with waits",
        "carrick-wire a_refusal_gives_its_name_back" says "how many there are of each kind"];
    /// The same, but only for the place that stands for any of its kind.
    AnyMayBeTakenBack => ["carrick-wire a_refusal_gives_its_name_back" says "a kind names a place that nobody has"];
    /// The errand before a refusal goes on, and counts its places from there on as the refusal did.
    ARefusalResetsTheSteps => ["carrick-wire a_refusal_gives_its_name_back" says "whose places have which names"];

    /// A thread ends its process for want of memory in the middle of a call. The call has no answer, and that is noted as another end.
    OneEndIsNotedTwice => ["carrick-ladder a_clone_may_end_its_caller" says "nobody has said that this may come of it"];
    /// A test wants no time slice to end, and they do. Then a program with one CPU runs another way each time, and a kill may miss its
    /// place by chance.
    ATestCantStopSlices => ["carrick-ladder no_slice_ends_if_a_test_says_so" says "a test has stopped the slices"];
    /// "At every place" is the same word as "there, and its thread is late". So it happens nowhere.
    OftenIsLate => ["carrick-ladder every_wait_may_take_a_while" says "nobody has queued for what was there"];
    /// A kernel says more than there is room for, and its record says that all of it is there.
    WhatIsLeftOutCounts => ["carrick-machine last_words_are_cut" says "how many bytes are there"];

    // The way along the list of threads. `carrick-mem` has the model of it, with the kernel's side.
    /// The count is taken only at the end. So a list that has changed on the way seems to have stood still.
    OnlyTheLastCountCounts => [
        "carrick-mem live::model::the_first_leaves_and_its_place_is_taken" says "it never was like that",
        "carrick-inspect threads::tests::another_thread_gets_the_place" says "was there all the time"];
    /// The count is odd at both looks, and the list is called whole in the middle of a change.
    HalfAChangeIsNone => ["carrick-inspect threads::tests::a_change_that_is_under_way" says "somebody is in the middle of it"];
    /// Whoever is met after the list has changed counts as a thread, whatever is in that place by then.
    WhoeverIsMetIsAThread => [
        "carrick-mem live::model::the_place_is_empty_now" says "it never was a thread",
        "carrick-inspect threads::tests::what_never_was_a_thread_is_shown_apart" says "it never was a thread"];
    /// The number may be newer than the look at the count that comes after it. So somebody else's word is a thread's number.
    ANumberIsReadAfterItsCount => ["carrick-mem live::model::the_place_is_empty_now" says "it never was a thread"];
    /// The links may be older than the first look at the count.
    TheWayBeginsBeforeTheCount => ["carrick-mem live::model::the_first_leaves_and_its_place_is_taken"
        says "it never was like that"];
    /// The last look at the count may be older than the links.
    TheWayEndsAfterTheCount => ["carrick-mem live::model::the_first_leaves_and_its_place_is_taken"
        says "it never was like that"];
    /// A place that was given back leads nowhere, and that is said of the list. It has only changed.
    ABrokenWayIsTheAnswer => [
        "carrick-mem live::model::the_place_leads_nowhere" says "it didn't stand still",
        "carrick-inspect threads::tests::a_change_wins_over_whatever_was_met" says "it has only changed"];

    // The ring. What its users can do wrong is on their own lists: `carrick`'s and `carrick-kernel`'s.
    /// The sender reads the head before it publishes the tail.
    PushDecidesFirst => [
        "carrick-wire model::holds::a_push_beside_the_last_look" says "neither found nor told",
        "carrick-wire model::holds::a_cpu_clears_its_interrupt_as_a_reply_comes" says "a thread sleeps for ever"];
    PushWithoutFence => [
        "carrick-wire model::holds::a_push_beside_the_last_look" says "neither found nor told",
        "carrick-wire model::holds::two_host_threads_answer_one_cpu" says "neither found nor told",
        "carrick-wire model::holds::a_cpu_goes_to_sleep_as_a_reply_comes" says "a thread sleeps for ever"];
    PopWithoutFence => [
        "carrick-wire model::holds::a_push_beside_the_last_look" says "neither found nor told",
        "carrick-wire model::holds::two_host_threads_answer_one_cpu" says "neither found nor told",
        "carrick-wire model::holds::a_cpu_goes_to_sleep_as_a_reply_comes" says "a thread sleeps for ever"];
    /// Somebody gives up on a machine, and hears that no answer was left in a ring. So no wake-up seems to be lost.
    NothingLiesInARing => [
        "carrick-wire a_ring_says_how_many_nobody_has_taken" says "nobody has taken them",
        "carrick whoever_gives_up_hears_what_nobody_took" says "nobody says"];
    /// It says that there is nothing after a single look.
    PopNeverLooksAgain => ["carrick-wire model::holds::a_push_beside_the_last_look"
        says "neither found nor told"];
    /// The count goes up before the number is in its place.
    TailBeforePlace => [
        "carrick-wire model::holds::two_pushes_beside_the_last_look" says "nobody sent this",
        "carrick-wire model::holds::a_slot_goes_round_twice" says "nobody sent this"];
    TailRelaxed => [
        "carrick-wire model::holds::a_request_is_whole" says "a request in pieces",
        "carrick-wire model::holds::a_reply_is_whole" says "a reply that isn't there yet"];
    LookRelaxed => [
        "carrick-wire model::holds::a_request_is_whole" says "a request in pieces",
        "carrick-wire model::holds::a_reply_is_whole" says "a reply that isn't there yet"];
    /// The model's numbers get their orders, and the CPU's own don't. An x86-64 CPU keeps them anyway.
    RealLoadsAreRelaxed => [
        "carrick-wire what_belongs_to_a_number_comes_with_it" says "Data race detected",
        "carrick-wire what_was_written_comes_with_its_number" says "Data race detected"] only_on "miri";
    RealStoresAreRelaxed => [
        "carrick-wire what_belongs_to_a_number_comes_with_it" says "Data race detected",
        "carrick-wire what_was_written_comes_with_its_number" says "Data race detected"] only_on "miri";
    /// The counts wrap at the number of places. So a full ring looks empty. And the model starts just below
    /// 2³², where the tail then seems to be further ahead than there are places.
    CountersStopAtTheTable => ["carrick-wire model::holds::the_counters_wrap"
        says "nobody sent this"];

    // A stream's bytes, while the host takes them.
    /// The host hears how much a program wrote, and doesn't see all of it yet.
    WrittenIsRelaxed => [
        "carrick-wire model::holds::a_line_beside_the_last_look" says "not what the program wrote",
        "carrick-wire model::holds::room_comes_with_the_answer" says "not what the program wrote"];
    WaitingIsRelaxed => [
        "carrick-wire model::holds::a_line_beside_the_last_look" says "not what the program wrote",
        "carrick-wire model::holds::room_comes_with_the_answer" says "not what the program wrote"];
    /// The kernel claims to have written more than its ring holds, or less than the host has taken.
    MoreThanARingPasses => ["carrick-wire a_look_finds_what_was_written" says "Err(BadSlot)"];

    // Time.
    /// Somebody works out how long a tick is, rounds that, and multiplies by it. At 24 MHz the clock loses 23 minutes in a day, and on
    /// a counter that is faster than 1 GHz it stands still.
    ATickIsWholeNanoseconds => ["carrick-wire a_year_is_right_to_the_nanosecond" says "ticks at"];
    /// A moment lies between two ticks, and whoever waits for it goes on at the first of them. So it sleeps for less than it asked.
    AMomentIsRoundedDown => [
        "carrick-wire no_moment_comes_too_early" says "too early",
        "carrick-ladder sleeping::a_sleep_ends_with_its_tick_and_not_before" says "an hour: a tick too early"];
    /// A program waits until a time that has long passed, and sleeps for as long as that is ago.
    BeforeIsAsFarAsAfter => [
        "carrick-wire a_wall_clock_says_how_long_ago_that_was" says "it's later",
        "carrick-ladder sleeping::a_time_that_has_come_is_no_sleep" says "how the parent ended"];
    /// Behind the last time that a number can say comes the first.
    AWallClockGoesRound => ["carrick-wire a_wall_clock_ends_and_doesnt_begin_again" says "it has gone round"];
    /// The host has corrected the wall clock, and each CPU goes by that at once.
    ACorrectedClockJumps => ["carrick-wire a_corrected_clock_never_goes_back" says "a jump"];
    /// A clock that is a millisecond ahead is set back by that. A program that looks twice sees the time go back.
    EachCorrectionIsAJump => ["carrick-wire a_corrected_clock_never_goes_back" says "a jump"];
    /// Somebody has set the host's clock by a year, and ours goes faster for a second.
    NoClockEverJumps => ["carrick-wire a_clock_that_is_far_away_jumps" says "it isn't right at once"];
    /// A CPU looks at the setting while the host writes it, and takes a half of each.
    TheWallIsReadInHalves => ["carrick-wire model::holds::a_setting_is_whole" says "a setting in pieces"];
    /// The host writes the new setting over the one that counts.
    TheHostWritesOverIt => ["carrick-wire model::holds::a_setting_is_whole" says "a setting in pieces"];
    /// The host doesn't say in which order it writes, or a CPU doesn't care. Each is enough to lose it.
    ASettingIsWrittenRelaxed => ["carrick-wire model::holds::a_setting_is_whole" says "a setting in pieces"];
    ASettingIsReadRelaxed => ["carrick-wire model::holds::a_setting_is_whole" says "a setting in pieces"];
    ASettingIsSaidRelaxed => ["carrick-wire model::holds::a_setting_is_whole" says "a setting in pieces"];
    ASettingIsHeardRelaxed => ["carrick-wire model::holds::a_setting_is_whole" says "a setting in pieces"];
    /// Host omits the full fence between setting the wall clock and checking `waiters`.
    HostWallWaiterFenceMissing => ["carrick-wire model::holds::a_sleeper_never_misses_a_wall_setting" says "sleeper missed setting"];
    /// Guest omits the full fence between registering in `waiters` and reading the wall clock.
    GuestWallWaiterFenceMissing => ["carrick-wire model::holds::a_sleeper_never_misses_a_wall_setting" says "sleeper missed setting"];

    // What an arm64 CPU says of itself.
    /// A CPU without floating point says so with all ones, and that is more than enough.
    AllOnesAreALot => ["carrick-wire a_cpu_that_lacks_something_is_named" says "without floating point"];

    /// A kernel was built without mistakes. Its boot record wants one, and it starts all the same.
    NobodyHearsThatNoneIsPlanted => ["carrick-wire mistake::a_build_without_mistakes_takes_none"
        says "nobody hears that it isn't planted"];

    // A packed image.
    /// A number that is too large leads behind the end of its table.
    AnyRowIsThere => ["carrick-wire what_isnt_in_the_file_isnt_found" says "there is no"];
    /// A file, a name or a link can lie outside its part of the image, or behind the image's end.
    APlaceMayBeOutside => ["carrick-wire what_isnt_in_the_file_isnt_found" says "isn't inside"];
    /// A program that maps the file would see what lies in front of it.
    AFileBeginsAnywhere => ["carrick-wire what_isnt_in_the_file_isnt_found" says "in the middle of a page"];
    /// Somebody makes a head whose sums come out right only because they wrap around.
    SumsWrapAround => ["carrick-wire no_part_lies_over_another" says "lie over each other"];
    /// A folder can be in itself, or in one that is in it. Whoever goes up from it never arrives.
    AnyFolderIsAbove => [
        "carrick-wire a_folder_is_in_one_before_it" says "is in folder",
        "carrick-linux whatever_is_damaged_has_an_answer" says "never gets to the root"];
    /// Whoever goes up arrives at a folder that nobody can name.
    AFolderNeedsNoName => ["carrick-wire a_folder_is_in_one_before_it" says "is called"];
    /// Every path begins at something that has no names in it.
    AnythingIsTheRoot => ["carrick-wire the_root_is_a_folder" says "is the root"];
    /// Whoever reads where a link leads asks for as much memory as all of the text has.
    ATextHasAnyLength => ["carrick-wire what_isnt_in_the_file_isnt_found" says "too long, or empty"];
    /// A program gets a name that is a path, and it may lead out of the folder.
    ANameMayHaveASlash => [
        "carrick-wire a_name_is_one_step" says "HasSlash",
        "carrick-linux whatever_is_damaged_has_an_answer" says "a slash in a name"];
    /// The head says how much text there is, and nobody asks whether that's right.
    AnyTextIsLongEnough => ["carrick-wire a_damaged_head_is_refused" says "word 8 "];
    /// An image is longer than all that a machine keeps for images, and nobody hears of it before it's mapped.
    AnImageHasNoLimit => ["carrick-wire a_head_says_where_everything_is" says "an image with"];
    /// A damaged word says that anybody may run a file.
    ANumberIsAYes => ["carrick-wire a_node_says_what_went_into_it" says "`runnable` is 2"];
    /// A word that means nothing yet is damaged, and nobody hears of it. Once it means something, old images say anything there.
    ASpareWordIsAnything => ["carrick-wire a_node_says_what_went_into_it" says "`spare` is 1"];
}
