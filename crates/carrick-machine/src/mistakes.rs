//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// The loader keeps a trace ring for the first CPU only, so the second writes into whatever comes
    /// after it.
    RingsForOneCpu => ["carrick-machine the_loader_keeps_its_places_apart" says "place 4 for"];
    /// A kick interrupts the CPU, and only then says why. The CPU looks in between and goes on.
    KickBeforeItsReason => ["carrick-machine kick_before_listen_is_kept_and_stop_clears_target"
        says "the CPU is out, and nobody had asked for that"];
    /// A CPU can't be made, and the others go on waiting for it.
    AbortTellsNobody => ["carrick-machine roster::tests::one_failed_bind_stops_all"
        says "nobody told it"];
    /// The loader forgets what the kernel needs behind its places. So a machine starts with too little memory, and its
    /// kernel breaks down.
    KernelNeedsForgotten => ["carrick-machine ram_too_small_for_the_tables_is_refused"
        says "a kernel without room for its own needs"];
    /// A machine may have more memory than the kernel has addresses for.
    MemoryOutOfReach => ["carrick-machine ram_and_images_stay_within_reach" says "up to 0x1000000000000"];
    /// Its images may lie where the kernel can't reach them.
    ImagesOutOfReach => ["carrick-machine ram_and_images_stay_within_reach" says "room up to 0x1000000000000"];
    /// Somebody reads what a CPU has noted, and it writes over that meanwhile. So a note is half old and half new.
    OldNotesCount => ["carrick-machine notes_are_whole_while_a_cpu_goes_on" says "it's half of another note"];
    /// A CPU makes notes faster than somebody reads them, so none is left. They say that it never made one.
    AFastCpuDidNothing => ["carrick-machine nobody_reads_a_ring_and_says_nothing_about_it" says "it made notes, and we couldn't read them"];
    /// A CPU's last note makes no sense. Whoever reads them leaves it out, and calls the one before it the last.
    AStrangeNoteIsSkipped => ["carrick-machine nobody_reads_a_ring_and_says_nothing_about_it" says "the last one is strange"];
    /// A CPU makes notes while somebody reads them. They say how many there were before.
    NobodySawItGoOn => ["carrick-machine wreck::tests::a_cpu_that_goes_on_is_seen" says "it made two more while we read"];
    /// A note that makes no sense may have said what ended the last sleep. They pass over it, and name what ended an earlier one.
    ASleepBehindAStrangeNote => ["carrick-machine a_strange_note_hides_what_ended_a_sleep" says "Nobody knows what ended its last sleep"];
    /// Something unknown ended a sleep, beside something known. Only that is named.
    AnUnknownCauseIsLeftOut => ["carrick-machine it_never_guesses_what_ended_a_sleep" says "something unknown (0x11)"];
    /// The host writes over code, and no soft CPU hears of it.
    WroteTellsNobody => [
        "carrick-machine a_write_is_heard" says "a write isn't heard as it was made",
        "carrick-machine wrote_returns_once_nobody_runs_the_old_code" says "nobody told a CPU at",
        "carrick-machine a_cpu_never_runs_what_was_replaced" says "not each was heard"];
    /// A kernel is loaded where a soft CPU ran something else before, and it doesn't hear of that.
    LoaderTellsNobody => ["carrick-machine the_loader_tells_of_all_that_it_writes"
        says "the loader doesn't tell what it writes"];
    /// Somebody listens already. A second one comes, is told that all is well, and never hears anything.
    ASecondOneHearsNothing => ["carrick-machine only_one_may_listen"
        says "a second one isn't told that nobody calls it"];
    /// The guest adds the whole time since the counter was 0 to a clock that has it already.
    TheCounterBeganNow => ["carrick-machine the_wall_clock_when_the_counter_was_0"
        says "a guest that adds its counter is wrong"];
    /// The first look at both clocks counts, however long the host has let something else run in the middle of it.
    TheFirstLookCounts => ["carrick-machine the_closest_look_counts" says "another look was closer"];
    /// A machine's clocks begin with its host's, and not with the machine.
    ItBeganWithTheHost => [
        "carrick-machine a_counter_begins_with_its_machine" says "it began earlier",
        "carrick-ladder a_machines_clock_begins_with_it" says "it began earlier"];
    /// This process may write into an image, and then all containers of that image see it.
    AnImageTakesWrites => ["carrick-machine an_image_takes_no_write" says "somebody wrote into it"];
    /// A soft CPU finds only what lies in the first image.
    OnlyTheFirstImage => ["carrick-machine a_soft_cpu_looks_into_the_images" says "in the second image"];
    /// A CPU is asked again before it has answered. The first question is called late, and is answered all the same.
    ALateAnswerCounts => ["carrick-machine look::tests::each_question_ends_once"
        says "a question has another end",
        "carrick-hvf adapter::look::a_late_answer_is_no_answer" says "a late answer counts" only_on "aarch64"];
    /// The machine ends with a question that is still open, and whoever asked never hears of it.
    AQuestionGoesWithItsMachine => ["carrick-machine a_question_at_the_end_has_an_end" says "a question got no end"];
    /// Registers print what they have, and right behind a trap that is a program's.
    PrintingShowsAProgramsNumbers => [
        "carrick-machine look::tests::a_register_that_nobody_knows_is_no_zero" says "a program's number may be in it",
        "carrick-hvf adapter::look::right_behind_a_trap_the_numbers_are_a_programs" says "somebody could post it" only_on "aarch64"];
    /// The clock is read for each CPU. So nobody can tell which looks belong together.
    EachCpuHasARoundOfItsOwn => ["carrick-machine a_round_has_one_time_and_an_answer_its_own" says "one round has two times"];
    /// An answer looks as if it had come at once, however long the CPU was kept.
    AnAnswerHasNoTimeOfItsOwn => ["carrick-machine a_round_has_one_time_and_an_answer_its_own" says "when it answered"];
    /// Whoever asks hears at once of a CPU that doesn't run, while the asker still has the machine's lock. So the machine can't end before that one is done.
    WhoeverAskedHearsAtOnce => ["carrick-machine look::tests::what_goes_wrong_is_said" says "whoever has a lock tells somebody"];
    /// The same, and only just before the asker has them.
    AskingTellsSomebody => ["carrick-machine asking_tells_nobody" says "somebody has heard of it already"];
    /// A question to a CPU that doesn't run is ended, and stays in its place. So it ends once more when nobody looks any more.
    ItsQuestionStaysInItsPlace => ["carrick-machine look::tests::what_goes_wrong_is_said" says "each of them ends once"];
    /// A look lets go of the lock before it sends its signal. Meanwhile the CPU's thread may end.
    ALookLetsGoFirst => ["carrick-machine a_thread_cannot_go_during_a_look" says "the thread went in the middle of a look"];
}
