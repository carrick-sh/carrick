//! What can go wrong in what tests stand on, and who notices.
carrick_wire::mistakes! {
    /// A hundred rounds have one fault too many. That is 4.01 in each and not 4, and somebody calls it 4.
    ACountIsRounded => ["carrick-ladder rounds::tests::one_more_in_a_hundred_rounds_shows" says "is as good as"];
    /// A time slice has ended in the middle of a run, and then any number is right.
    ACutExcusesEverything => ["carrick-ladder rounds::tests::a_cut_explains_so_much_and_no_more" says "cuts can't do",
        "carrick-ladder rounds::tests::a_cut_that_changes_nothing_explains_nothing" says "14 cuts can't do"];
    /// In a shell's fork each round has one fault too many. Ten cuts allow as many, and nobody asks where the entries are that go with them.
    AFaultAloneIsFine => ["carrick-ladder rounds::tests::a_fault_alone_is_no_cut" says "faults and entries, more by"];
    /// A program was cut, and one fault more is counted than there was. The bounds allow it, and only the entries tell.
    ACutCostsAFaultAlone => ["carrick-ladder clocks::a_cut_in_a_fork_with_three_pages" says "faults and entries, more by this"];
    /// A right that didn't come back is excused, though no space has stayed. So a copy too many passes.
    ASpaceStaysUncounted => ["carrick-ladder rounds::tests::only_a_counted_space_excuses_a_copy" says "no space has stayed"];
    /// Any refusal by an old entry is excused, though no right came back. So a flush that a CPU never got passes.
    AnyOldEntryIsFine => ["carrick-ladder old_entries::tests::only_a_right_excuses_an_old_entry" says "old entries are excused by"];
    /// A time slice has ended in the middle of a run, and that is as good as a right that came back. So a flush that is lost passes.
    ACutIsARight => ["carrick-ladder rounds::tests::only_a_right_stands_for_a_flush" says "a flush is lost"];
    /// A time slice has ended in the middle of a run. That costs a switch more, and somebody calls it a mistake.
    ACutIsNoExcuse => ["carrick-ladder rounds::tests::a_cut_explains_so_much_and_no_more" says "cuts may do",
        "carrick-ladder clocks::a_cut_in_a_threads_life" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_there_and_back" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_beside_sleepers" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_after_a_first_child" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_fork" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_fork_with_three_pages" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_start" says "with 1 cuts at",
        "carrick-ladder clocks::a_cut_in_a_pipe" says "with 1 cuts at"];
    /// A program was over before anybody asked. The one round after its end passes for one of the program's.
    ARoundAfterItsEndIsLikeAnyOther => ["carrick-ladder look_cost::tests::a_round_after_the_end_is_no_round_of_the_program" says "AsksAfterItsEnd"];
    /// Whoever reads a program's output stops once there is enough of it. Then the program writes into a pipe that nobody has.
    WhoeverReadsHasEnough => ["carrick-ladder look_cost::tests::all_is_read_and_the_end_is_kept" says "all of it is read"];
    /// A layer that takes a name away has none of the marks for it.
    AMarkIsForgotten => ["carrick-ladder yardstick::tests::the_layers_make_the_same_image"
        says "nobody has taken these away"];
    /// The same in the root. Of our programs, only `lists ours` asks for that name.
    AMarkInTheRootIsForgotten => ["carrick-ladder yardstick::tests::the_layers_make_the_same_image"
        says "nobody has taken these away"];
    /// Each file and folder in a folder of ours has every right.
    EverybodyMayDoAll => ["carrick-ladder layers::a_folder_has_what_our_image_has"
        says "has the rights 777"] only_on "x86_64";
    /// Two names of one file become two files.
    AHardLinkIsACopy => ["carrick-ladder yardstick::tests::two_names_are_one_file"
        says "two is another file"];
    /// A record from the other CPU is as good as one from this one.
    ARecordFromTheWrongCpu => ["carrick-ladder a_record_for_another_program_is_refused"
        says "RecordError::ArchMismatch"];
    /// A machine is stuck if a program takes long, whatever it does meanwhile. On a busy host some take very long.
    ASlowMachineIsStuck => ["carrick-ladder gets_on::tests::a_slow_machine_isnt_stuck" says "it gets on",
        "carrick-ladder whoever_gets_on_has_its_time" says "it gets on"];
    /// A program makes calls again and again, and a test waits for it for ever.
    ItMayCallForEver => ["carrick-ladder gets_on::tests::nobody_waits_for_ever"
        says "it calls again and again"];
    /// A line that ends badly is timed all the same. If it fails at once on both sides, carrick is as fast as Docker.
    ABadRoundIsTimed => ["carrick-ladder a_timed_line_that_fails_ends_the_shell" says "a line that fails"];
    /// The runner doesn't say which case has to notice a mistake. So whichever comes first does, and the words are another one's.
    AnyCaseMayNotice => ["carrick-ladder named::tests::a_list_names_the_case" says "any case may notice it"];
    /// A list names the case in which the kernel crashes, and the runner doesn't see that it's one. So the test goes through all others first.
    ACrashIsNobodysCase => ["carrick-ladder named::tests::a_list_names_the_case" says "all others run before the one that crashes"];
    /// A test says of a crash first where it was, in a line of its own. That changes with the code, so no list can name the case and the words.
    ItsPlaceComesFirst => ["carrick-ladder run::tests::a_crash_has_its_case_and_its_words_in_one_line" says "no list can name both"];
    /// The longer time that `starts` needs on our own arm64 CPU goes to every case. So one that hangs is noticed later.
    AnyCaseHasLonger => ["carrick-ladder early::tests::only_starts_has_longer_and_only_on_our_arm_cpu"
        says "who has longer there"];
    /// `starts` has the longer time on every CPU.
    StartsHasLongerAnywhere => ["carrick-ladder early::tests::only_starts_has_longer_and_only_on_our_arm_cpu"
        says "who has longer elsewhere"];
    /// `starts` has as long as the others on our own arm64 CPU, and a slow machine of GitHub's needs more.
    StartsHasNoLonger => ["carrick-ladder early::tests::only_starts_has_longer_and_only_on_our_arm_cpu"
        says "who has longer there"];
    /// A program of a slice prints what it does on Linux, and makes a call that nobody has written. Nobody hears of that.
    AnUnknownCallIsFine => ["carrick-ladder early::tests::whatever_runs_makes_no_unknown_call"
        says "one that runs, with an unknown call"];
    /// The runner names a case that the test doesn't have, and the test runs nothing and passes.
    NobodyHasThisCase => ["carrick-ladder named::tests::a_case_that_nobody_has_is_no_pass" says "it would run nothing and pass"];
    /// Somebody has tried a mistake by hand, and `CARRICK_CASE` is still set. An ordinary run goes through that case alone and passes.
    ALeftoverCaseCounts => ["carrick-ladder named::tests::only_a_run_with_a_mistake_has_one_case"
        says "an ordinary run leaves cases out"];
    /// A program ends in another way than on real Linux, and nobody says what it wrote before that. So one red run isn't enough to know why.
    OnlyItsEndIsSaid => ["carrick-ladder a_record_for_another_program_is_refused" says "nobody knows why it has stopped"];
    /// Without a mistake one place is enough too, so the test passes and has gone nowhere else.
    APlaceAloneWillDo => ["carrick-ladder named::tests::only_a_mistake_has_one_place" says "a healthy kernel passes at one place"];
    /// Our runner wants one case with nothing planted, and the test takes that for a name that somebody left behind. So no new program is
    /// ever ready.
    NobodyMeansACaseAlone => ["carrick-ladder a_case_that_somebody_left_behind_is_an_error" says "a case alone"];
    /// A list doesn't name the place where memory has to run out. So chance finds one, and the words are another one's now and then.
    ChanceMayFindThePlace => ["carrick-ladder named::tests::a_list_names_the_place_that_chance_may_miss"
        says "chance finds the place"];
    /// The list names a call that only x86-64 has. Here all is well, and on a Mac nobody notices the mistake.
    EveryCallIsThere => ["carrick-ladder named::tests::a_list_names_the_place_that_chance_may_miss"
        says "a call that this CPU hasn't got"];
    /// The list names the place, and the test goes wherever chance wants all the same.
    ChanceFindsThePlace => ["carrick-ladder a_named_place_is_the_only_one" says "it went elsewhere"];
    /// The budget of a program ends before all of its places have had their turn, and chance decides which ones have.
    APlaceIsLeftToChance => ["carrick-ladder whoever_misses_a_place_of_threads_is_wrong" says "chance decides about"];
    /// A run doesn't get to its place, and nobody finds that odd.
    AnyRunMayMiss => ["carrick-ladder whoever_misses_a_place_of_threads_is_wrong" says "nobody minds that no run got there"];
    /// A run has missed its place, and the slices that ended are told as other losses of a CPU.
    TheLossesAreSwapped => ["carrick-ladder a_miss_says_how_a_cpu_was_lost" says "5 times as its slice ended, and 3 times otherwise"];
    /// It says 0 and 0 each time, and whoever reads that looks for another cause.
    ARunNotesNoLoss => ["carrick-ladder a_run_notes_how_it_lost_its_cpu" says "a run has lost its CPU and doesn't note it"];
    /// The facts of a program don't say any more that it has places of threads, so chance decides about these again.
    AProgramLosesItsMark => [
        "carrick-ladder each_place_of_threads_may_lack_memory" says "execve_threads-fails-in-turns doesn't go to each place",
        "carrick-ladder each_wait_of_threads_may_take_a_while" says "execve_threads-fails-in-turns doesn't go to each place"];
    /// A program has ended as it does on real Linux, and nobody looks at what it wrote.
    OnlyTheEndIsCompared => ["carrick-ladder a_program_that_must_fail_fails"
        says "that isn't what it did"];
    /// A test has found what is wrong, and goes on waiting for a program that never ends.
    OneMistakeIsntEnough => ["carrick-ladder gets_on::tests::nobody_waits_in_vain" says "it is wrong anyway"];
    /// One of the machines beside each other has found it, and doesn't tell the others.
    ItKeepsItToItself => ["carrick-ladder nobody_waits_beside_a_mistake"
        says "it still ran for 30s without a call or a fault"] only_waits 1;
    /// A list says `only_waits` of a test without a machine, and nobody hears of it before a whole run ends red.
    AnyoneMayOnlyWait => ["carrick-ladder whoever_only_waits_has_a_machine" says "nobody hears of it"];
    /// A list says `only_builds` of a test that may start a machine, and nobody hears of it before a whole run ends red.
    AnyoneMayOnlyBuild => ["carrick-ladder whoever_only_builds_has_no_machine" says "nobody hears of it"];
    /// The runner takes the list's word for it. So a test that starts a machine runs beside others, and each disturbs the others' counts.
    ABuildMayHaveAMachine => ["carrick-ladder a_build_with_a_machine_is_refused" says "a machine goes unnoticed"];
    /// The runner starts one machine more than it may. On Linux two tests share the CPUs that each wants to itself.
    OneMachineTooMany => ["carrick-ladder only_so_many_machines_run_at_once" says "a machine too many"];
    /// A test needs CPUs that run at the same moment, or has a short limit of its own, and two others with a machine run beside it.
    AnybodyHasNeighbours => ["carrick-ladder some_have_the_host_to_themselves" says "somebody runs beside it"];
    /// Every host runs three tests with a machine at once, and nobody has measured that but on a Mac.
    ThreeMachinesAnywhere => ["carrick-ladder only_a_mac_runs_several_machines" says "how many run at once on linux"];
    /// The runner lets two builds run beside each other. The second waits for the first one's folder, inside its own limit.
    BuildsMeet => ["carrick-ladder builds_never_meet" says "two builds at once"];
    /// The builds start after all others. They go one at a time, so in the end everybody waits for the last ones.
    BuildsGoLast => ["carrick-ladder builds_never_meet" says "a build is among the first"];
    /// Cargo isn't told how many cores it has. So it takes all of them, beside tests that wait for a limit.
    ABuildTakesEveryCpu => ["carrick-ladder a_build_hears_how_many_cores_it_has" says "how many jobs Cargo may start"];
    /// The step that runs the tests that only build on arm64 Linux is gone, and they run nowhere there.
    NobodyBuildsOnArm => ["carrick-ladder whoever_only_builds_does_so_on_arm_too" says "no job on arm64 Linux runs them"];
    /// The runner looks for a machine in a test program and never finds one.
    AMachineHasNoName => ["carrick-ladder symbol_links_vm_distinguishes_hypervisor_binaries" says "whether it has a machine"];
    /// Somebody starts a machine in the file for tests that only build.
    ABuildStartsAMachine => ["carrick-ladder no_machine_means_none" says "it starts a machine, so it isn't one for `NO_MACHINE`"];
    /// A drain list that belongs to the host thread. Whoever has the CPU next finds nothing on it.
    TheListIsTheThreads => ["carrick-ladder the_drain_list_follows_the_cpu"
        says "the list stayed with the thread"];
    /// A CPU that has an alarm keeps it, whatever it is told.
    TheOldAlarmStays => ["carrick-ladder an_alarm_comes_in_time_and_once"
        says "the old alarm came"];
    /// An alarm that is set just as the old one rings is never lost.
    ANewAlarmAlwaysStays => ["carrick-ladder an_alarm_that_rings_takes_the_next_one_along"
        says "passes, and should stop"];
    /// A CPU gives back every page table that it gets for a stack.
    NoStackKeepsATable => ["carrick-ladder one_table_is_for_64_stacks" says "nobody needed a table"];
    /// A kernel that frees the frames of a stack, and gives them to another one, never finds out.
    AFrameIsInTwoStacks => ["carrick-ladder a_frame_is_in_one_stack"
        says "passes, and should stop"];
    /// A thread that another CPU runs next still has the last one's data.
    AThreadKeepsItsCpu => ["carrick-ladder two_cpus_switch_threads"
        says "a thread has another CPU than the one that switched to it"];
    /// A stack that is prepared again goes on with whoever was there before.
    TheOldLifeGoesOn => ["carrick-ladder a_stack_lives_twice"
        says "somebody came back from the dead"];
    /// A machine is over at the first halt, whatever the other CPUs still do.
    TheFirstHaltEndsIt => ["carrick-ladder a_crash_after_a_halt_counts" says "passes, and should stop"];
    /// A CPU has found that something is wrong and halts, and the machine waits for one that waits for that CPU.
    AFindingWaitsForTheOthers => ["carrick-ladder a_finding_waits_for_nobody"
        says "the machine goes on, and a CPU has failed"];
    /// What a CPU was told before it began is wiped out when it begins. That takes a quick waker, so the mistake
    /// waits there until one has come.
    AnEarlyWakeIsLost => ["carrick-ladder a_crash_after_a_halt_counts" says "passes, and should stop"];
    /// One CPU says that all is well, and nobody looks at what the others said.
    OneDoneIsEnough => ["carrick-ladder whatever_isnt_done_is_the_result"
        says "one CPU hid what another said"];
    /// A program never finds what the last one left in the CPU's registers.
    EveryProgramStartsClean => ["carrick-ladder a_register_stays_until_the_kernel_loads_another"
        says "is gone by itself"];
    /// A flush for this CPU only.
    FlushForgetsTheOthers => [
        "carrick-ladder a_stale_translation_is_used_until_the_flush"
            says "CPU 1 still has the old page",
        "carrick-ladder rows::a_mapping_takes_anothers_place" says "a page of before",
        "carrick-ladder rows::a_reader_never_sees_the_old_page" says "it reads the old page",
        "carrick-ladder futexes::a_futex_in_a_page_that_a_fork_copies" says "Loaded"];
    /// What a CPU finds after a flush is what is there when somebody has waited for it. So a flush that begins
    /// before the entries change looks right.
    AFlushLooksWhenItIsOver => ["carrick-ladder a_flush_is_for_what_changed_before_it"
        says "a flush reached what changed after it began"];
    /// Of two flushes that overlap, whichever ends last says what a CPU finds.
    AnOldFlushBringsItBack => ["carrick-ladder a_flush_is_for_what_changed_before_it"
        says "an old flush brought back an old page"];
    /// A flush that ends after a new page was published, and began before, says that nothing is there.
    AFlushTakesAwayANewPage => ["carrick-ladder a_flush_that_began_earlier_leaves_a_new_page"
        says "a page has gone that is there for everybody"];
    /// A CPU looks at an entry only when a program uses the page.
    NobodyLooksAhead => ["carrick-ladder a_cpu_may_look_before_a_page_is_used"
        says "didn't look before it used the page"];
    /// A copy lets go of the page before it has moved the bytes. Then a flush doesn't wait for it.
    ThePageIsLetGoTooEarly => ["carrick-ladder nobody_is_left_in_an_old_page"
        says "a copy went on in a page that was gone"];
    /// A CPU that has refused something finds the same old entry the next time.
    ARefusedEntryStays => [
        "carrick-ladder a_refusal_makes_one_cpu_look_again" says "goes on refusing",
        "carrick-ladder rows::the_last_one_keeps_the_page" says "a fault that never ends"];
    /// Whatever has changed at a page, a CPU finds it once it has refused something. Then a flush that comes too late never shows.
    AnyRefusalLooksAgain => [
        "carrick-ladder a_refusal_makes_one_cpu_look_again" says "it finds what nobody has told it",
        "carrick-ladder a_write_needs_the_right_to_write" says "wrote to a page that may only be read"];
    /// The same for whatever happens to a page after its right came back.
    ARaisedPageIsForgiven => ["carrick-ladder a_refusal_makes_one_cpu_look_again" says "nobody has flushed since it changed"];
    /// One CPU has refused something, and all of them find the new entry after that. Then no test would see that a CPU still has the
    /// old one.
    ARefusalIsForAll => ["carrick-ladder a_refusal_makes_one_cpu_look_again" says "looks again for another CPU"];
    /// A CPU that looks into the tables each time. A flush that is missing never shows.
    NothingIsRemembered => ["carrick-ladder a_stale_translation_is_used_until_the_flush"
        says "forgot the old page by itself"];
    /// A CPU that finds a new page at once, although nobody has published it.
    AnEmptyEntryIsReadAgain => ["carrick-ladder a_new_page_is_there_once_it_is_published"
        says "found what nobody has published"];
    /// A CPU that has found nothing sees at once what another one has published.
    NobodyNeedsABarrier => ["carrick-ladder a_new_page_is_there_once_it_is_published"
        says "CPU 1 has had no barrier"];
    /// A CPU that is refused looks at the page table no more, though the refusal was an exception. So a kernel that has seen that the page
    /// is there, and only asks again, does so for ever.
    ARefusalIsNoBarrier => ["carrick-ladder a_new_page_is_there_once_it_is_published" says "CPU 1 finds nothing",
        "carrick-ladder threads::a_word_that_comes_after_the_cpu_has_refused_it" says "the word was there"];
    /// A CPU never sees a new page before somebody has published it.
    NothingIsThereTooEarly => ["carrick-ladder a_new_page_may_be_there_too_early"
        says "never saw a page too early"];
    /// Whoever takes the kernel's entries in a first table for a program's doesn't notice.
    TheKernelsPartIsEmpty => ["carrick-ladder the_kernels_part_is_no_programs"
        says "passes, and should stop"];
    /// A CPU faults at an entry that another one is about to publish, and somebody counts how often. Then a slow host makes a test red.
    WhatIsOnItsWayCounts => ["carrick-ladder a_fault_may_come_back_until_the_entry_is_published"
        says "a fault that never ends"];
    /// Nobody will publish an entry any more, and nobody notices.
    ItIsOnItsWayForEver => [
        "carrick-ladder an_entry_that_a_program_left_behind_never_comes" says "nobody notices",
        "carrick-ladder an_entry_that_a_sleeper_left_behind_never_comes" says "nobody notices",
        "carrick-ladder an_entry_that_a_halted_cpu_left_behind_never_comes" says "nobody notices"];
    /// Somebody notes where the other CPUs are, and only then looks for the entry. One of them has come from a program and written it in between.
    ThePlacesAreOld => ["carrick-ladder an_entry_may_come_while_a_cpu_looks_for_it"
        says "a fault that never ends"];
    /// The program has gone on since, and the same entry is on its way there once more.
    ANoteOutlivesItsFault => ["carrick-ladder the_same_entry_may_be_on_its_way_twice"
        says "a fault that never ends"];
    /// Whoever writes another entry at each fault, and publishes none, gets away with it.
    ANewEntryIsFree => ["carrick-ladder another_entry_at_each_fault_never_comes"
        says "nobody notices"];
    /// A program comes back only if there is something in `pending`.
    NobodyComesBackForNothing => ["carrick-ladder a_program_may_come_back_for_nothing"
        says "never came back for nothing"];
    /// A CPU that runs what is in the frame now.
    NewCodeRunsAtOnce => ["carrick-ladder code_runs_as_it_was_published"
        says "ran code that nobody has published"];
    EveryPageMayBeWritten => ["carrick-ladder a_write_needs_the_right_to_write"
        says "wrote to a page that may only be read"];
    EveryPageMayRun => ["carrick-ladder a_page_that_may_not_run_faults"
        says "ran what may not run"];
    ACopyJumpsOverAHole => ["carrick-ladder a_copy_stops_at_a_hole"
        says "went on behind the hole"];
    /// A CPU that copies all bytes of a page at once. A test that takes four of them for one number passes then,
    /// and fails on an Apple M4.
    ACopyIsOnePiece => ["carrick-ladder a_copy_may_have_parts_of_two_pages"
        says "each copy had one page"];
    /// `queue` looks for the thread's CPU after it has let the thread run.
    QueueLooksAtAGoneSeat => ["carrick-ladder a_seat_may_go_before_queue_returns"
        says "there is no CPU 4294967295"];
    /// A wake for a CPU that is awake is forgotten, although it may be about to fall asleep.
    OnlySleepersAreWoken => ["carrick-ladder idle_returns_for_a_wake_that_came_first"
        says "every CPU is idle, and nothing will wake one"];
    /// A CPU looks at `pending` and falls asleep in two steps. The wake comes in between, and nobody hears it.
    /// That is a few nanoseconds, so the mistake waits there until one has come.
    AWakeFallsInTheGap => ["carrick-ladder no_wake_falls_between_the_last_look_and_the_sleep"
        says "a wake got lost"];
    /// The test stops the clock in two steps: it looks at the time, and then it says that the clock stands there. A CPU looks in between,
    /// and hears of an earlier time after that. It waits there until one has.
    TheClockGoesBack => ["carrick-ladder a_clock_that_stops_never_goes_back" says "time went back"];
    /// Every CPU sets CPU 0's alarm.
    OneAlarmForAll => ["carrick-ladder each_cpu_has_an_alarm_of_its_own"
        says "it has another's alarm"];
    /// Two CPUs start the clock at once, and the first looks at `stands` and `clock` outside the lock in two steps.
    /// It waits in between until the other has started the clock, so it mistakes a running clock for a stopped one.
    AClockStartsInTwoSteps => ["carrick-ladder two_cpus_start_the_clock_together"
        says "a clock that was stopped cannot run again"];
    /// A machine is over once its CPUs have finished, whatever they still have to do for each other.
    TheLastErrandIsLost => ["carrick-ladder the_last_errand_counts" says "passes, and should stop"];
    /// The same if an alarm is due, and the clock hasn't said so yet.
    ADueAlarmIsLost => ["carrick-ladder an_alarm_that_is_due_counts" says "passes, and should stop"];
    /// A program of slice 2 isn't on our list, so nobody ever runs it.
    ListForgetsOne => ["carrick-ladder the_list_is_the_query" says "ours, and the page's"];
    /// Whoever asks for a program in a child gets it as process 1, and most of them say the same there.
    EverybodyIsProcess1 => [
        "carrick-ladder every_form_of_every_program::as_a_child" says "grandchildren that process 1 inherited",
        "carrick-ladder every_form_of_every_program::after_an_exec" says "grandchildren that process 1 inherited"];
    /// A program that another one should become is that one's child from its start. It says the same, without any `execve`.
    NobodyBecomesAProgram => ["carrick-ladder run::tests::a_program_after_an_exec_is_another_ones_child" says "begins as itself"];
    /// A case lacks nothing any more, and still stands on the list of those that nobody compares.
    AFinishedOneStaysListed => ["carrick-ladder every_form_of_every_program::as_process_1" says "have all that they ask for"];
    /// A run of all programs says only the first thing that is wrong.
    OneFindingHidesTheOthers => ["carrick-ladder programs::tests::no_finding_hides_another" says "somebody isn't named"];
    /// A name on that list has no case. No test could ever take it off, so the slice would never close.
    ANameWithoutACase => ["carrick-ladder programs::tests::whoever_is_unfinished_is_a_case" says "no case has these names"];
    /// Nobody asks real Linux what a program says after an `execve`. The test that asks stays green, because all others agree.
    NobodyAsksAfterAnExec => ["carrick-ladder programs::tests::linux_is_asked_about_each_case"
        says "nobody asks Linux about these, Execed"];
    /// A case that lacks something in one form counts as unfinished in the other one too.
    OnePlaceIsEverywhere => ["carrick-ladder programs::tests::a_case_may_lack_something_in_one_place"
        says "assertion `left == right` failed"];
    /// A test is ignored on arm64 Linux with no word about it, and the only job that has such a CPU is green.
    NobodySaysWhy => ["carrick-ladder only_those_that_say_why_may_be_ignored" says "nobody says why"];
    /// That job is green whatever its tests ignore.
    AnyoneMayBeIgnored => ["carrick-ladder only_those_that_say_why_may_be_ignored" says "nobody says a word"];
    /// A case that is too slow for our own arm64 CPU is gone, and its name still stands there.
    ASlowOneIsNoCase => ["carrick-ladder whoever_is_too_slow_is_a_case" says "no case has these names"];
    /// One program hangs, and a later one does something else than on Linux. The first one doesn't hide the second.
    OneNeverEnds => ["carrick-ladder every_form_of_every_program::as_process_1"
        says "descriptors: OutputMismatch"] only_waits 2;
    /// A program of a later slice is on none of our lists, so its slice begins without a record of it.
    EarlyListForgetsOne => ["carrick-ladder early::the_lists_are_the_page"
        says "ours, and the page's"];
    /// A program of ours is built and compared with its source, but no case runs it.
    AProgramHasNoCase => ["carrick-ladder early::every_program_of_ours_has_a_case"
        says "nobody runs these"];
    /// A case stands on the list of those that must pass, and on that of a slice that hasn't begun.
    ACaseIsOnBothLists => ["carrick-ladder early::what_must_pass_isnt_only_recorded"
        says "these must pass, and are only recorded"];
    /// The parts in which GitHub asks Linux aren't all cases, so nobody asks about some.
    ThePartsLeaveOneOut => ["carrick-ladder part::tests::the_parts_are_all_cases"
        says "in 1 parts"];
    /// A test that asks Linux has another name now, so GitHub's job runs none and says that all is well.
    ATestThatAsksHasGone => ["carrick-ladder part::tests::a_test_that_has_gone_is_missed"
        says "renamed"];
    /// A pull request changes a test, and the mistakes that this test has to notice are left out.
    ATestsFileDoesntCount => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of crates/carrick-ladder/tests/uses.rs"];
    /// A helper that nobody knows changes, and with it what many tests notice. All their mistakes are left out.
    WhatNobodyKnowsIsNothing => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of ", "carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// A helper of tests has a mistake planted in it, and only a `mod` line in another file says that it's for tests. So it counts as
    /// a part of the product, and what those tests notice is left out.
    AnyModuleShips => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of ", "carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// A test has moved to another package, and nobody says that a mistake still looks for it at the old place.
    AnyNameIsATest => ["carrick-ladder reach::tests::a_mistake_names_a_test_that_is_there" says "one that a macro makes is there"];
    /// The models of one crate have a file in them that belongs to another one's tests. It changes, and only those tests count.
    NobodyBorrowsATest => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of crates/carrick-lends/tests/lent.rs",
        "carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// A document changes, and the rule takes it for one that nobody reads. What its readers notice is left out.
    NobodyReadsADocument => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "after a change of docs/the-design.md"];
    /// One pull request in a batch changes the lock file. So everything is in reach, and nobody hears that another one left a
    /// mistake out.
    ABatchIsOneChange => ["carrick-ladder reach::tests::a_change_reaches_what_it_touches"
        says "nobody hears that a pull request left it out"];
    /// A crate borrows the tests of another one, and we have their file as `a/../b`. Git says `b`, and a change of it reaches nobody.
    ABorrowedFileHasAnotherName => ["carrick-ladder reach::tests::every_file_is_known_or_reaches_whoever_could_use_it"
        says "git has no such files"];
    /// A crate that only tests use changes, and only its own tests count.
    OnlyItsOwnTestsCount => ["carrick-ladder reach::tests::a_helper_reaches_whoever_tests_with_it" says "is left out"];
    /// Somebody wants to try only the mistakes that a change is about, and waits for an hour.
    EverythingIsNear => ["carrick-ladder reach::tests::a_change_is_about_some_of_what_it_reaches" says "it is about these"];
    /// Pull requests leave out what they can't reach, and nobody notices that the night doesn't try it either.
    NobodyTriesThemAll => ["carrick-ladder every_part_is_started" says "nobody tries what they leave out"];
    /// The job that tries the mistakes leaves a part out, or is green though one of them is red. Nobody notices.
    WhoTriesThemMayBeExcused => ["carrick-ladder whoever_tries_the_mistakes_has_no_excuse" says "nobody notices"];
    /// A new program is tried at some places like all the others, so another choice makes the next pull request red.
    ChanceDecidesAboutNewOnes => ["carrick-ladder named::tests::a_new_program_runs_alone_too" says "chance decides about a new one"];
    /// Each part of a run tries every case of a new program alone, and not only its share. For one with a long case that takes a part past its limit.
    EachPartTriesAllNewCases => ["carrick-ladder named::tests::all_parts_together_try_each_new_case_once" says "each new case runs once in"];
    /// A case of a new program fails alone, and nobody hears why until all others have run. If the job is ended before that, nobody ever does.
    ItsWordsComeAtTheEnd => ["carrick-ladder named::tests::the_last_run_alone_can_be_the_bad_one" says "only the end says why it failed"];
    /// The last line of a part says how many mistakes it has tried, and nothing about the cases of new programs.
    NobodyCountsTheNewCases => ["carrick-ladder the_last_line_of_a_part_counts_all_that_it_tried" says "how many new cases"];
    /// A workflow calls `mistakes.sh` with something that it doesn't know. Nobody hears of it before somebody starts that workflow.
    AWorkflowMayAskAnything => ["carrick-ladder every_call_of_a_workflow_is_understood" says "it knows no such part"];
    /// All places of a long case take longer than a test may, and a pull request that changes it runs into the limit.
    ALongOneRunsAlone => ["carrick-ladder named::tests::a_new_program_runs_alone_too" says "a long one would run into the limit"];
    /// A run has tried a quarter of a case's places, and its last words don't say so.
    APartLooksWhole => ["carrick-ladder named::tests::a_part_says_that_it_is_one" says "it looks like a whole run"];
    /// The night leaves out a part of a long case, and nobody hears of it.
    TheNightForgetsAPart => ["carrick-ladder part::tests::the_night_tries_each_part_of_the_long_cases" says "a part is never tried"];
    /// A case has more places than the kernel can list. Each part tries a few by chance, and passes.
    APartNeedsNoList => ["carrick-ladder a_part_without_a_list_is_wrong" says "a part passes without its places"];
    /// A case has more places than the kernel can list. A run of this case alone goes to none of them by itself, and passes.
    NoKindIsAMust => ["carrick-ladder a_program_alone_stumbles_at_each_kind_of_place" says "it has tried the first place of each kind"];
    /// How many places a case has differs from run to run, and only if they are few enough this time, a run alone has to go to all of them.
    LuckSaysWhatIsAMust => ["carrick-ladder luck_does_not_say_what_is_a_must" says "with a few places less it would have to go to all of them"];
    /// The same, and a run that got to none of them passes too.
    NobodyCountsTheKinds => ["carrick-ladder a_run_alone_gets_to_some_kinds" says "a run passes that got to no kind of place"];
    /// A run alone has more to do than it has time for, and goes on until something else ends it.
    ARunAloneIgnoresItsTime => ["carrick-ladder a_run_alone_says_that_its_time_is_over" says "it goes on past its time"];
    /// Nearly all runs of a part never get to their places, and the part passes.
    APartMayMissNearlyAll => ["carrick-ladder a_part_gets_to_some_of_its_places" says "a part passes that has missed nearly all"];
    /// A run is told its part of the places, and leaves some of it out. All parts together lack them.
    APartLeavesPlacesOut => ["carrick-ladder the_parts_of_a_case_are_all_its_places" says "nobody has tried these"];
    /// The runner says a test which case is alone, and the test still tries only some of it.
    ChanceDecidesAboutOneAlone => ["carrick-ladder a_program_alone_stumbles_at_every_place" says "it has left some out"];
    /// Runs on one CPU always get to their place. If none does on two, half of all have got there, and that looks well.
    AllCpusAreOneCount => ["carrick-ladder a_program_alone_may_miss_many_places" says "one CPU hides it"];
    /// The first program has names from a rare run, and all others don't get to say how they went (#5284).
    TheFirstSpeaksForAll => ["carrick-ladder the_first_program_does_not_speak_for_all" says "only the first one missed any"];
    /// The threads of a program that runs alone come in a rare order just when somebody asks for its places. Then it counts as wrong.
    OneAloneIsLikeAll => ["carrick-ladder a_program_alone_may_miss_many_places" says "its threads came in a rare order"];
    /// A new program goes wrong alone, and all is well because the others did it right before.
    NobodyHearsOfARunAlone => ["carrick-ladder named::tests::the_last_run_alone_can_be_the_bad_one" says "nobody hears of it"];
    /// Its facts have changed, and the runner has heard of no new program.
    NobodyKnowsWhoIsNew => ["carrick-ladder reach::tests::a_change_of_facts_names_its_program" says "who has changed"];
    /// Somebody changes a comment in a program, and all of its cases run alone, though not a byte of it is another one.
    AnyWordIsAnotherProgram => ["carrick-ladder reach::tests::another_comment_is_no_other_program" says "its bytes are the same"];
    /// `ready.sh` calls a head ready that hasn't its base in it, so somebody reviews what never lands like that.
    AnOldBaseWillDo => ["carrick-ladder ready::tests::a_head_without_its_base_isnt_ready" says "an old base"];
    /// Somebody goes on working while `ready.sh` runs. So its tests see other files than the review will, and it says "ready" all the same.
    OnlyTheBeginningCounts => ["carrick-ladder ready::tests::whoever_goes_on_working_hears_of_it" says "somebody has gone on"];
    /// It says nothing of the tests that this machine doesn't run.
    NobodyMissesATest => ["carrick-ladder ready::tests::what_nobody_has_run_is_named" says "a test for another machine"];
    /// It says that all is well with a new program, and not which of its places nobody has tried.
    AllOfItWasTried => ["carrick-ladder ready::tests::what_nobody_has_run_is_named" says "a place that nobody got to"];
    /// It checks files that nobody has committed, and the pull request hasn't got them.
    TheRestIsForgotten => ["carrick-ladder ready::tests::a_head_without_its_base_isnt_ready" says "what nobody has committed"];
    /// A case without a record is ready for its review.
    ARecordMayBeMissing => ["carrick-ladder ready::tests::a_case_without_its_record_is_named" says "a record that has gone"];
    /// A pull request with a missing record starts all the big jobs anyway.
    AMissingRecordStartsEverything => ["carrick-ladder a_missing_record_stops_the_run" says "a missing record must fail"];
    /// `scripts/stumble.sh` goes on even when less than 20 GiB of disk space is free.
    AStumbleWithoutRoomGoesOn => ["carrick-ladder low_disk_space_stops_the_run" says "must stop below 20 GiB free"];
    /// A new program of a later slice runs already, and nobody tries it beside busy processes. The text doesn't say so either.
    WhatRunsAlreadyMayFail => ["carrick-ladder named::tests::a_later_case_waits" says "nobody runs it beside busy processes"];
    /// A case that still misses a call stumbles too, and no record says what is right for it there.
    WhoeverWaitsStumblesToo => ["carrick-ladder named::tests::whoever_waits_doesnt_stumble" says "a case that still misses a call stumbles"];
    /// Each of the tests that share the new cases counts only its own, so together they try too many alone.
    EachPartCountsForItself => ["carrick-ladder named::tests::a_new_program_runs_alone_too" says "each part counts for itself"];
    /// Three tests share the programs that stumble. None of them has this one.
    AProgramIsInNoShare => ["carrick-ladder named::tests::each_program_is_in_one_share" says "a program is in no share, or in two"];
    /// The text says nothing of the cases that nobody can check yet.
    NobodySaysWhoWaits => ["carrick-ladder named::tests::a_later_case_waits" says "nobody hears of the later ones"];
    /// Nobody hears that a new test may notice nothing at all.
    NobodyAsksForItsMistake => ["carrick-ladder ready::tests::a_new_test_needs_a_mistake_or_a_reason" says "whom no mistake names"];
    /// Only new tests run beside busy processes, and not those with other lines.
    AChangeIsntSeen => ["carrick-ladder ready::tests::a_new_test_needs_a_mistake_or_a_reason" says "a test that has changed"];
    /// A test that fails now and then passes, because the first run was a good one.
    OneGoodRunIsEnough => ["carrick-ladder ready::tests::one_bad_run_of_ten_is_enough" says "the last run"];
    /// The busy processes go on after everything else has ended.
    TheyStayBusy => ["carrick-ladder ready::tests::nobody_stays_busy" says "they stay busy"];
    /// Half an hour goes by before somebody hears that the tree isn't clean.
    ASlowPointIsTriedAnyway => ["carrick-ladder ready::tests::what_takes_minutes_waits_for_the_rest" says "nobody needs it"];
    /// `ready` ignores a failing GitHub check run and calls the commit green.
    RedCheckIsIgnored => ["carrick-ladder ready::tests::github_checks_reports_red_checks" says "red check"];
    /// `ready` treats a still-running GitHub check as green.
    RunningCheckIsGreen => ["carrick-ladder ready::tests::github_checks_still_running_is_not_ready" says "still running"];
    /// `ready` counts a skipped GitHub job as a green one.
    SkippedCheckIsGreen => ["carrick-ladder ready::tests::github_checks_skipped_is_no_green" says "must never count as green"];
    /// `ready` treats a missing `gh`, failed `gh`, or commit with no check runs as green.
    NoAnswerFromGitHubIsGreen => ["carrick-ladder ready::tests::github_checks_no_pr_or_no_answer_is_not_ready" says "no answer"];
    /// `ready` counts non-quick-set jobs (such as `miri` or `ships`) toward the quick-set green count.
    FullSetCountsForReady => ["carrick-ladder ready::tests::github_checks_only_lints_and_quick_set_count" says "only lints and quick set"];
    /// `ready` reports green even when GitHub's lint jobs have not both passed.
    MissingLintIsGreen => ["carrick-ladder ready::tests::github_checks_requires_lints" says "lints required"];
    /// `ready` reports green even when GitHub's `limits` job has not passed (so other checks may still be pending or failed).
    MissingLimitsIsGreen => ["carrick-ladder ready::tests::github_checks_requires_limits" says "limits required"];
    /// All mistakes of a test are left out, and with them the test, which runs nowhere else.
    NobodyRunsItAnyMore => ["carrick-ladder reach::tests::a_test_that_only_a_planted_build_runs_isnt_left_alone"
        says "left: []"];
    /// Somebody mistypes the name of a program that they want a record of. Nobody is asked, and the answer is that all is well.
    AnUnknownNameIsFine => ["carrick-ladder ask::tests::a_name_that_nobody_has_is_an_error"
        says "assertion `left == right` failed"];
    /// The record of a case in a child of process 1 has a name of its own, and no test knows who that is.
    NobodyAsksAboutAChild => ["carrick-ladder ask::tests::somebody_asks_about_each_name"
        says "nobody asks Linux about"];
    /// A run asked about no case at all, and there is no new record. That looks as if Linux had said what the records say.
    NobodyWasAsked => ["carrick-ladder take::tests::a_log_has_its_records" says "something is wrong"];
    /// A pull request has a program without a record, and its checks are green: whoever comes for new records is glad about them, and
    /// here everybody is.
    NobodyMissesARecord => ["carrick-ladder ask::tests::a_new_record_is_fine_only_for_whoever_came_for_it"
        says "These have no record in the tree yet"];
    /// Linux says something else than a record, and the run is green.
    AnotherAnswerIsFine => ["carrick-ladder ask::tests::another_answer_is_a_mistake_in_every_run"
        says "it ended with 3"];
    /// A record is damaged, and the test says that there is none yet and that somebody should ask Linux.
    AWrongRecordIsMissing => ["carrick-ladder a_missing_record_isnt_a_wrong_one"
        says "this record is wrong, and not missing"];
    /// A job on GitHub lets each crash start a program, and the machine runs out of memory.
    ACrashMayStartAProgram => ["carrick-ladder crash::tests::a_job_stops_it_first" says "nobody stops it"];
    /// A case waits for a later slice, and keeps its own slice early for as long. So nobody ever has to run the others.
    ACaseForLaterCounts => ["carrick-ladder early::a_case_for_later_keeps_no_slice_early"
        says "`openempty` is for later"];
    /// A program that goes wrong takes the memory of the whole machine, and the ones beside it fail.
    MemoryHasNoLimit => ["carrick-ladder no_program_takes_all_the_memory"
        says "it got them all"] only_on "x86_64";
    /// The memory of a program ran out, Docker says so too late, and the program's end counts as its answer.
    WhoIsKilledHasAnswered => ["carrick-ladder native::tests::who_is_killed_hasnt_answered"
        says "somebody killed it"] only_on "x86_64";
    /// A case waits for a later slice, and that one never hears of it.
    NobodyAsksForItAgain => ["carrick-ladder early::a_case_for_later_keeps_no_slice_early"
        says "`openempty` waited for slice 4"];
    /// A program prints its record although Linux refused it a call, and nobody asks why.
    NobodyNeedsItsCalls => ["carrick-ladder early::a_program_without_its_calls_says_so"
        says "recursionguard didn't notice"];
    /// A case that has to pass goes without a list of its calls, and nobody objects.
    AnybodyMayGoUnheard => ["carrick-ladder refused::tests::only_a_later_slice_has_cases_that_nobody_hears"
        says "`wait4` can go unheard"];
    /// Nobody heard the last call that a program made, and its record looks like any other.
    ALostCallIsFine => ["carrick-ladder early::a_lost_call_is_seen" says "nobody misses `write`"];
    /// Whoever listens to a program's calls goes before the program has been ended. Linux refuses it every call from then on, and it goes
    /// on with that.
    TheListenerLetsGoFirst => ["carrick-ladder listen::tests::a_filter_stays_until_the_program_has_been_ended"
        says "the filter went before the program"] only_on "x86_64";
    /// The part with its file leaves a test out, and no other part has it.
    ALongTestIsLost => ["carrick-ladder every_long_test_runs_once" says "left out, and in no part"];
    /// The part with a long test's file runs it too. That costs minutes, and nobody hears of it.
    ALongTestRunsTwice => ["carrick-ladder every_long_test_runs_once" says "runs with its file too"];
    /// A test needs a kernel that checks itself no longer, and still nobody runs it with the one that ships.
    AnOldReasonStays => ["carrick-ladder ships::tests::an_old_reason_is_an_error" says "it passes, whatever it says"];
    /// It fails there for a reason that nobody knows, and that is taken for the known one.
    AnyFailureWillDo => ["carrick-ladder ships::tests::an_old_reason_is_an_error" says "it fails for another reason"];
    /// A test says the listed words on its way, and then the kernel crashes. The words are there, and nobody hears of the crash.
    AWordOnTheWayWillDo => ["carrick-ladder ships::tests::an_old_reason_is_an_error" says "it said so on its way"];
    /// Most tests of the kernel have it from a module that they share. None of them would run with the one that ships.
    ASharedModuleIsNobodys => ["carrick-ladder ships::tests::whoever_asks_for_a_kernel_is_found"
        says "it has the kernel from the module `machine`"];
    /// No part of a run in parts tries a mistake, and each part is green.
    APartLosesOne => ["carrick-ladder every_mistake_is_in_one_part" says "times instead of once"];
    /// The slowest tests come in one part, and everybody waits for that one.
    TheSlowOnesMeet => ["carrick-ladder every_mistake_is_in_one_part" says "the slow ones meet"];
    /// The longest test has as long as all others, and a slow machine ends it.
    NobodyMayTakeLonger => ["carrick-ladder a_long_test_has_a_longer_limit" says "may take"];
    /// A test fails with nothing planted, and everybody waits until all others have run too.
    ABrokenTestStopsNobody => ["carrick-ladder a_test_that_is_broken_anyway_ends_the_run" says "nobody runs after it"];
    /// CI starts fewer parts than there are, and nobody tries what the others have.
    APartNeedntStart => ["carrick-ladder part::tests::a_job_has_all_its_parts"
        says "one part is missing"];
    /// CI runs the tests in parts, and a file of them is in none.
    AFileIsInNoPart => ["carrick-ladder every_test_is_in_one_part" says "stumble: in 0 parts"];
    /// A part leaves out some tests by their names, and nobody asks who has them.
    AHalfIsAWhole => ["carrick-ladder two_halves_are_one_part" says "the tests with a word are lost"];
    /// A bare word before `--` chooses among tests unnoticed.
    ABareWordIsFine => ["carrick-ladder two_halves_are_one_part" says "a bare word before --"];
    /// The workflow doesn't start the parts of the tests that the script names, and nobody says so.
    APartOfTheChecksIsForgotten => ["carrick-ladder part::tests::a_workflow_that_forgets_the_checks_is_noticed"
        says "forgotten"];
    /// The workflow starts the parts of the tests, but for one that another line takes away.
    APartOfTheChecksIsLeftOut => ["carrick-ladder part::tests::a_workflow_that_leaves_a_part_out_is_noticed"
        says "left out"];
    /// A file looks like tests, and no program has it. Nobody says so.
    AFileOfTestsIsLost => ["carrick-ladder part::tests::a_file_of_tests_that_nobody_compiles_is_noticed"
        says "nobody compiles these"];
    /// The build script overlooks a program's file, so nobody runs that program.
    AFileIsLeftOut => ["carrick-ladder every_file_is_found_and_formatted" says "the files, and what we know"];
    /// It sees that something is wrong with a file, and builds.
    AWrongFileIsBuilt => ["carrick-ladder a_wrong_file_stops_the_build" says "stops the build"];
    /// An exception without a reason is as good as any other.
    NobodyAsksWhy => ["carrick-ladder the_compiler_looks_at_every_file" says "nobody asks: const _: () = assert!(check::says_why"];
    /// A case says which slice it's for, and that slice has no list.
    ASliceHasNoList => ["carrick-ladder every_case_is_on_a_list" says "nobody runs these"];
    /// A case runs already, and only slice 3's do so in a test. So nobody hears if carrick loses one of another slice.
    OnlyATriedSliceIsRun => ["carrick-ladder every_case_is_on_a_list" says "nobody runs these"];
    /// The tool that takes the lists apart loses a case, and that one is never run again.
    ACaseGetsLost => ["carrick-ladder every_entry_gets_into_a_file" says "no list of cases has"];
    /// It loses the last row of each table of `docs/linux.md`.
    ARowGetsLost => ["carrick-ladder every_row_becomes_an_entry" says "not as in entries.txt"];
    /// An ignored test counts as one that runs. So nobody misses one that only a planted build runs, and that no mistake names.
    AnIgnoredTestRuns => ["carrick-ladder a_test_that_nobody_runs_is_named" says "nobody misses it"];
    /// A step of CI counts as one that runs a test, though its build ignores it.
    AnyStepWillDo => ["carrick-ladder a_test_that_nobody_runs_is_named" says "that step doesn't run it"];
    /// A brace in a string of several lines ends the module around it, so all tests behind that have wrong names.
    WordsAreCode => ["carrick-ladder what_a_string_says_is_no_test" says "a string is code"];
    /// A file of tests says at its top that it's only for Linux, and nobody reads that. So a mistake may need one of them on a Mac.
    AWholeFileIsEverywhere => ["carrick-ladder a_test_that_a_mac_lacks_is_named" says "nobody misses it"];
    /// A test in a module is read as one beside it. So no list names it as we do, and whatever is wrong with it stays unseen.
    AModuleHasNoName => ["carrick-ladder whoever_reads_finds_what_the_compiler_finds" says "the compiler has other tests"];
    /// Every program of a package starts under Miri, for a single test. That takes minutes.
    EveryProgramStarts => ["carrick-ladder only_the_program_with_the_test_starts" says "they all start"];
    /// Somebody renames a test that Miri runs, and hears of it only from CI.
    ATestThatMiriRanHasGone => ["carrick-ladder under_miri::tests::a_test_that_miri_should_run_is_there"
        says "Miri runs what isn't there"];
    /// A test stands behind the last part, below our lists of mistakes. `miri.sh` never comes to it, and all is well.
    NobodyReadsBehindTheMistakes => ["carrick-ladder under_miri::tests::a_test_behind_the_mistakes_is_an_error"
        says "it counts as one that runs"];
    /// A test is for Miri only, and stands in no part. So nobody ever runs it.
    NobodyWaitsForMiri => ["carrick-ladder under_miri::tests::a_test_that_only_miri_runs_is_missed"
        says "nobody misses it"];
    /// The workflow has no step any more for what Miri looks at, and all is well.
    APartOfMirisIsForgotten => ["carrick-ladder under_miri::tests::a_workflow_that_forgets_miri_is_an_error"
        says "nobody misses `"];
    /// A test's folder is still there when the test is over.
    AFolderStays => ["carrick-ladder folder::tests::nothing_is_left_of_a_folder" says "stays behind"];
    /// A new child has to get its first page before it can go on where its parent has forked. That looks like a fork of its own.
    ANewChildForks => ["carrick-ladder meetings::tests::a_new_childs_first_fault_is_no_fork"
        says "it has only begun"];
    /// Whoever waits in a call and sleeps has no CPU, and what the next one does there is still that call.
    SleepersAreStillAtIt => ["carrick-ladder meetings::tests::a_call_ends_where_its_caller_falls_asleep"
        says "it slept"];
    /// A CPU has had the lock after a call was over, and that call has met somebody all the same.
    WhoeverHasTheLockIsInACall => ["carrick-ladder meetings::tests::two_calls_meet_if_one_has_what_the_other_wants"
        says "after 3 notes"];
    /// A storm that is too small has the meetings of the one before it.
    AStormBeginsWithTheLastOne => ["carrick-ladder meetings::tests::what_was_before_doesnt_count"
        says "that was before"];
    /// The image or the container has changed, and the old records of the early programs still count.
    AnotherRunnerIsTheSame => ["carrick-ladder early::a_record_of_another_runner_is_refused"
        says "nobody asks Linux again"];
    /// Whoever takes records out of a log believes that all of them were made in one image.
    ARecordFitsAnyImage => ["carrick-ladder take::tests::a_record_belongs_to_its_image"
        says "it is of this image"];
    /// A program does fewer rounds on carrick than in Docker, writes as many bytes and ends well. Its time counts, and carrick looks
    /// faster than it is.
    TheLengthIsEnough => ["carrick-ladder times::tests::fewer_rounds_with_as_many_bytes_arent_the_same"
        says "assertion `left == right` failed"];
    /// The turns differ so much that they settle nothing, and the medians decide all the same.
    AnUnevenRunCounts => ["carrick-ladder times::tests::an_uneven_run_is_no_measure"
        says "assertion `left == right` failed"];
    /// Docker's times are taken for carrick's, so a slow carrick is good.
    TheSidesAreSwapped => ["carrick-ladder times::tests::each_side_is_who_it_is"
        says "carrick is slower"];
    /// One program is good, and nobody hears of the one before it that was too slow.
    OneGoodOneIsEnough => ["carrick-ladder times::tests::the_worst_answer_is_the_tools"
        says "one is too slow"];
    /// Two copies of the tool run side by side, and each slows the other down.
    TwoMayTimeAtOnce => ["carrick-ladder times::tests::only_one_times_at_once"
        says "two of them time at once"];
    /// The tree isn't the one that the result names, and the result doesn't say so.
    NobodySaysWhatChanged => ["carrick-ladder times::tests::a_result_names_its_commit"
        says "WITH CHANGES"];
    /// Docker is tied to two CPUs, and carrick runs on whichever is free.
    CarrickRunsAnywhere => ["carrick-ladder cpus::tests::a_tied_thread_ties_those_that_it_starts"
        says "nobody is tied"] only_on "x86_64";
    /// Something runs beside all turns and slows Docker more than carrick, so carrick is good.
    NobodyMissesWhatWasTaken => ["carrick-ladder times::tests::a_steady_load_makes_nobody_good"
        says "Docker lost time"];
    /// Whatever the two CPUs did was for the program that is timed, so nobody ever took anything from it.
    NobodyElseWasBusy => ["carrick-ladder cpus::tests::whatever_isnt_ours_was_taken"
        says "others were busy too"];
    /// The host of a virtual machine has the CPUs, nobody in there sees who, and nobody says so.
    StolenTimeIsNobodys => ["carrick-ladder times::tests::a_steady_load_makes_nobody_good"
        says "it was stolen"];
    /// The host refuses to run a CPU, its thread goes to the other one for a moment, and the tool stops for a wrong reason.
    ANarrowOneIsntTied => ["carrick-ladder cpus::tests::a_thread_that_leaves_a_cpu_is_still_tied"
        says "it is on one of the two"];
    /// Docker gets two CPUs that are the two halves of one core, and is slower there.
    TwoOnOneCoreWillDo => ["carrick-ladder cpus::tests::two_cores_with_one_cache"
        says "assertion `left == right` failed",
        "carrick-ladder cpus::tests::as_many_cores_as_somebody_wants" says "assertion `left == right` failed"];
    /// Docker gets two CPUs without a common cache although there are others, and is slower there.
    AnyTwoCoresWillDo => ["carrick-ladder cpus::tests::two_cores_with_one_cache"
        says "assertion `left == right` failed"];
    /// Nobody names a program, one of the slice isn't timed yet, and the slice could close.
    NobodyMissesAProgram => ["carrick-ladder times::tests::only_all_of_them_close_a_slice"
        says "assertion `left == right` failed"];
    /// `against-docker` should time a fork with 64 MiB in use, and tells the program nothing of that. It does so on both sides, so
    /// they agree.
    NobodyAsksForTheMemory => ["carrick-ladder programs::tests::a_timed_fork_is_told_all" says "what forks is told"];
    /// The time without a round has one. So a fork is taken for a part of the memory's first touch.
    TheFirstTouchForksToo => ["carrick-ladder programs::tests::a_timed_fork_is_told_all" says "what forks is told"];
    /// What the first touch took is still in what is said to be the rounds alone.
    TheFirstTouchStaysIn => ["carrick-ladder times::tests::the_first_touch_is_said_by_itself"
        says "assertion `left == right` failed"];
    /// The first touch is timed once in a turn. That is over in a few milliseconds, and Linux counts what others had in tens of them.
    OneStartIsATurn => ["carrick-ladder programs::tests::a_timed_fork_is_told_all" says "what forks is told"];
    /// Docker's Linux has no huge pages for `forks`, so its forks take 20 times as long, and carrick is good beside them.
    SmallPagesAreFastEnough => ["carrick-ladder times::tests::without_huge_pages_nobody_is_good"
        says "assertion `left == right` failed: WhoeverAsks"];
    /// The setting is right, and too few huge pages were left. Nobody notices.
    NobodyCountsTheHugePages => ["carrick-ladder times::tests::without_huge_pages_nobody_is_good"
        says "30 of 32"];
    /// `touches` takes new memory in every round, and enough huge pages for one round only looks fine.
    OneRoundOfHugePagesIsEnough => ["carrick-ladder times::tests::every_round_needs_its_huge_pages"
        says "127 for 300 rounds"];
    /// One turn of `touches` had huge pages and the other 9 didn't, and nobody warns.
    OneGoodTurnHidesTheRest => [
        "carrick-ladder times::tests::every_round_needs_its_huge_pages" says "one good turn",
        "carrick-ladder times::tests::half_of_the_turns_need_their_huge_pages" says "good turns"];
    /// A `touches` row took less than a second in Docker or others had the CPUs, and nobody says so.
    AShortMeasureSaysNothing => ["carrick-ladder times::tests::a_short_or_disturbed_measure_says_so"
        says "short run"];
    /// Nobody tells `rewrite` how much memory to take, so it counts as a small one, and runs without huge pages.
    NobodyKnowsWhatItTakes => ["carrick-ladder times::tests::whoever_has_much_in_use_needs_huge_pages"
        says "who needs huge pages"];
    /// A new page seems to take a second or more, and nobody divides by how many there were.
    OnePageTakesAsLongAsAll => ["carrick-ladder times::tests::a_new_page_has_a_time_of_its_own"
        says "what a page took"];
    /// Both sides are told of half as many pages, so a page seems to cost half of what it does. The first test asks real Linux, so a Mac
    /// can't run it.
    HalfOfThePagesWillDo => ["carrick-ladder each_measured_program_does_its_share" says "not what touches-1 asks for",
        "carrick-ladder each_measured_program_runs" says "touches-1"] only_on "x86_64";
    /// Nobody names a program, and what a new page costs decides whether the slice closes. No program only touches pages.
    ThePagesDecideToo => ["carrick-ladder times::tests::what_is_only_measured_closes_no_slice"
        says "it would close a slice, or keep it open"];
    /// Processes have no list of mappings in common. So four threads seem to be as fast as four processes, and nobody hears that they
    /// stand in line.
    ThreadsAreTimedAsProcesses => ["carrick-ladder programs::tests::whoever_touches_is_told_all"
        says "what they are told"];
    /// A `vfork` beside a busy thread is what the old carrick was so slow at, and a `fork` is timed in its place.
    AVforkIsTimedAsAFork => ["carrick-ladder programs::tests::whoever_has_a_busy_thread_is_told_all"
        says "what they are told"];
    /// The children are timed in place of the thread's rounds. So a thread that hardly comes to its work beside forks seems fast.
    OnlyTheChildrenAreTimed => ["carrick-ladder programs::tests::whoever_has_a_busy_thread_is_told_all"
        says "what they are told"];
    /// Nobody is in the way of a single thread, and what it writes is right all the same. So a lock that is slow seems fast.
    OneThreadHasTheLock => ["carrick-ladder programs::tests::whoever_stands_in_the_way_is_told_all"
        says "what the threads are told"];
    /// Nobody computes beside the one that sleeps, and what it writes is right all the same. So a sleep that is late seems fast.
    ASleepIsTimedAlone => ["carrick-ladder programs::tests::whoever_waits_for_events_is_told_which" says "what they are told to wait for"];
    /// Both are numbers, and the program takes them in any order. Only real Linux is asked here, so a Mac can't run it.
    ThreadsAreTakenForRounds => ["carrick-ladder each_timed_thread_does_its_share" says "not what contended asks for"]
        only_on "x86_64";
    /// One thread runs through before the next has begun, and the lock seems to be fast. Nobody sees that it had no work.
    NobodyHearsOfTheCalls => ["carrick-ladder times::tests::a_turn_says_what_was_taken" says "5000 calls"];
    /// The tree that each thread keeps is forgotten, so what is right looks wrong.
    TheKeptTreeIsForgotten => ["carrick-ladder trees_writes_what_its_record_says" says "not what trees asks for",
        "carrick-ladder each_timed_program_runs" says "trees"];
    /// Linux lists all its settings and puts the one that holds in brackets. The first one is `always`.
    TheFirstWordIsTheSetting => ["carrick-ladder times::tests::a_setting_is_the_word_in_brackets"
        says "assertion `left == right` failed"];
    /// Carrick has all that a program asks for, and nobody hears that it should be timed now.
    AFinishedOneIsntTimed => ["carrick-ladder whatever_isnt_timed_yet_lacks_something"
        says "hello lacks nothing"];
    /// Whoever builds carrick into a program of their own gets a kernel with their flags. `build.rs` of `carrick-linux` makes
    /// it, and has this mistake and the next seven.
    TheirFlagsGetIn => ["carrick-ladder somebody_elses_crate" says "another kernel than ours"] only_builds 4;
    /// And one with the profile from their Cargo config file, where a number may wrap without a word.
    TheirProfileGetsIn => ["carrick-ladder somebody_elses_crate" says "another kernel than ours"] only_builds 4;
    /// Their config file has a folder for all builds, and the kernel's goes there too. A `cargo build --release` of theirs would
    /// then wait for ever for the Cargo that it has started itself.
    TheKernelIsBuiltInTheirFolder => ["carrick-ladder somebody_elses_crate" says "the kernel was built in their folder"] only_builds 4;
    /// The kernel's sources change, and whoever has built it once keeps the old one.
    NobodyWatchesTheKernelsFiles => ["carrick-ladder a_changed_kernel_is_built_again" says "an old kernel"] only_builds 4;
    /// Cargo looks for every crate that our tests use before it builds the kernel, which needs none of them.
    TheKernelNeedsTheInternet => ["carrick-ladder the_kernel_needs_no_internet" says "it needs more than what is here"] only_builds 4;
    /// A `.DS_Store` beside our crates is taken for one of them, and then nothing can be built.
    EveryNameIsACrate => ["carrick-ladder what_isnt_a_crate_is_left_alone" says "a stray file stops the build"] only_builds 4;
    /// The tests' slow host answers a report at once. So a test that only passes with such a host fails on a busy machine, and nowhere
    /// else.
    AReportIsAnsweredAtOnce => ["carrick-ladder a_report_is_answered_last" says "the report, and the question for a command"];
    /// Somebody's folder has an accent that follows its letter, and Rust's way to write that isn't TOML's.
    RustWritesTheFolder => ["carrick-ladder somebody_elses_crate" says "TOML parse error"] only_builds 4;
    /// Somebody's Rust can't build our kernel, and all they get is what Cargo says about that.
    NobodySaysWhatIsMissing => ["carrick-ladder a_rust_that_lacks_the_target_says_so"
        says "nobody says what to do"] only_builds 4;
    /// The linker's script is looked for beside the package that asks. Only our own `crates` have it there. `build/kernel-file.rs` has
    /// this mistake and the next two.
    AKernelFileLiesBesideItsLeaf => ["carrick-ladder a_kernel_file_from_elsewhere"
        says "no kernel file from elsewhere"] only_builds 4;
    /// Somebody's kernel file lacks its CPU's crate, and all they get is what the compiler or the linker says about that.
    NobodySaysThatACpuIsMissing => ["carrick-ladder a_kernel_file_without_its_cpu"
        says "nobody says what is missing"] only_builds 4;
    /// Our small personality needs a crate of Linux's. Then nobody can leave Linux out, and nobody hears of it.
    TheToyBringsLinux => ["carrick-ladder a_kernel_file_without_linux"
        says "crates of Linux's in a kernel without it"] only_builds 4;
    /// Cargo hears that the kernel depends on which mistake is planted. So it builds one for each of them, and all of them together take
    /// hours.
    EachMistakeBuildsItsKernel => ["carrick-ladder all_mistakes_share_a_kernel" says "it builds the kernel again"] only_builds 4;
    /// A test waits for something that a machine tells nobody. The machine has stopped, and the test sees that only once its time is over.
    NobodyLooksWhetherItRuns => ["carrick-ladder whoever_waits_hears_that_the_machine_has_stopped"
        says "it heard that the machine has stopped only after"];
    /// Linux says something else than the record that is here, and the new one takes its place without a word.
    AChangedAnswerIsTaken => ["carrick-ladder take::tests::an_answer_that_changed_is_no_new_record"
        says "nobody saw that the answer changed"];
    /// A container never came, and only the listener's error is told, not Docker's.
    TheReasonIsLost => ["carrick-ladder listen::tests::a_container_that_never_comes_says_why"
        says "no such image"] only_on "x86_64";
    /// Nobody tells the listener that the container is gone, so it waits until its time is over.
    NobodyHangsUp => ["carrick-ladder listen::tests::a_container_that_never_comes_says_why"
        says "hasn't called"] only_on "x86_64";
    /// What Docker takes to make a container counts as the program's time. On a busy machine it's over before the program has begun.
    DockersTimeCountsToo => ["carrick-ladder listen::tests::a_programs_time_begins_when_it_comes"
        says "it had all the time it needed to come"] only_on "x86_64";
    /// The refused calls of `wait4-groups` are taken for those of `wait4-clones`, because it is the same program.
    ArgumentsDontCount => ["carrick-ladder native::tests::a_list_is_of_one_case" says "it is another case"]
        only_on "x86_64";
    /// A program says something else while somebody listens, and its calls are taken for all that it makes.
    NobodyComparesWhoIsHeard => ["carrick-ladder native::tests::only_who_said_the_same_was_heard"
        says "it said something else"] only_on "x86_64";
    /// Somebody listens to a program only once, and what a thread did in that run is taken for what it always does.
    OneRunSaysAllCalls => ["carrick-ladder native::tests::a_call_that_comes_only_sometimes_is_marked"
        says "somebody listened once"] only_on "x86_64";
    /// A log has two records of one case, and only the first one says that a call comes sometimes. That is lost.
    TheSecondAnswerIsEnough => ["carrick-ladder take::tests::a_call_that_comes_only_sometimes_is_no_change"
        says "the mark is lost"];
    /// A call that a program makes only sometimes isn't among its calls, and nobody waits for carrick to have it.
    SometimesIsNever => ["carrick-ladder native::tests::a_call_that_comes_only_sometimes_is_marked"
        says "all that it makes"] only_on "x86_64";
    /// A program didn't make the call this time that somebody wanted to refuse, and counts as one that ends without it.
    OneRefusalIsEnough => ["carrick-ladder native::tests::a_call_that_comes_only_sometimes_is_really_refused"
        says "it came late"] only_on "x86_64";
    /// A case ends in a way that its facts don't have, and nobody says so. Then a batch finds it.
    AnyEndWillDo => ["carrick-ladder early::facts_that_say_too_little_are_named" says "nobody misses `after`"] only_on "x86_64";
    /// A case runs in a container that lacks its files, and what it says there is taken for the end that Linux gives it.
    AnyImageWillDo => ["carrick-ladder early::a_case_of_another_image_is_refused" says "nobody has put its files there"] only_on "x86_64";
    /// The same if it ends early for any other reason.
    AnyWholeRunWillDo => ["carrick-ladder loses::tests::a_whole_run_is_its_record" says "it has ended early"] only_on "x86_64";
    /// A program loses each kind of call only once, when it comes for the first time.
    TheFirstTimeIsEnough => ["carrick-ladder loses::tests::a_small_program_loses_each_of_its_calls" says "it was lost only once"] only_on "x86_64";
    /// A program that burns its CPU gets as many runs as any other, and a pull request waits for eight minutes.
    ASlowProgramGetsThemAll => ["carrick-ladder loses::tests::a_slow_program_gets_fewer_runs" says "it takes many minutes"] only_on "x86_64";
    /// Whoever listens says that there is no memory, and lets the call through.
    MemoryNeverRunsOut => ["carrick-ladder who_listens_can_take_something_away" says "it had no memory"] only_on "x86_64";
    /// Whoever listens says that a child was killed, and it goes on.
    NobodyIsKilled => ["carrick-ladder who_listens_can_take_something_away" says "it was killed"] only_on "x86_64";
    /// A child is killed, its container ends because of that, and whoever killed it can't say so any more. Then nobody was killed.
    ACutKillTookNothing => ["carrick-ladder a_container_may_end_before_whoever_kills_says_so" says "it was killed"] only_on "x86_64";
    /// Whoever listens lets the call through that he has to refuse.
    NobodyIsRefused => ["carrick-ladder who_listens_can_refuse_a_call" says "it was refused"] only_on "x86_64";
    /// Whoever listens keeps a program's input to himself. It finds the null device, and says something else than its record.
    WhoIsHeardHasNoInput => ["carrick-ladder who_is_heard_says_the_same" says "reads_input"] only_on "x86_64";
    /// A program makes a call that nobody has heard before, only not each time. Its new record goes into the tree like that.
    ANewCallIsOnlySometimes => ["carrick-ladder take::tests::a_call_that_comes_only_sometimes_is_no_change"
        says "nobody saw the new call"];
    /// The file that slice 4 sorts has a line fewer than it says, and nobody compares it with anything.
    ALineIsForgotten => ["carrick-ladder lines::tests::they_are_always_the_same" says "how many lines there are"];
    /// Any program may still make calls when its time is over, and nobody sees that its list is too short.
    AnybodyMayGoOn => ["carrick-ladder native::tests::only_who_said_the_same_was_heard"
        says "it went on"] only_on "x86_64";
    /// The refused calls of a record are of an older program, and nobody sees it.
    AnyListWillDo => ["carrick-ladder take::tests::a_record_that_doesnt_fit_itself_is_refused"
        says "something is wrong"];
    /// A record is only a digest, and nobody can read what the program wrote.
    NobodyMissesTheText => ["carrick-ladder take::tests::a_record_that_doesnt_fit_itself_is_refused"
        says "something is wrong"];
    /// The known Linux 6.12 poll-after-failed-write rule excuses any poll revents mismatch.
    KnownRuleExcusesAnyPollDiff => ["carrick-ladder known_rule_poll_after_failed_write_counts_and_is_strict"
        says "known rule must not excuse other poll bits"];
    /// The 1-in-100 discarded-sequence limit is ignored.
    DiscardLimitIgnored => ["carrick-ladder discard_rate_limit_enforces_one_in_hundred"
        says "over 1 in 100 discarded must fail"];
    /// The 1-in-100 stopped-early-sequence limit is ignored.
    StoppedEarlyLimitIgnored => ["carrick-ladder stopped_early_rate_limit_enforces_one_in_hundred"
        says "over 1 in 100 stopped early must fail"];
    /// A mistake whose witnesses are all skipped on a machine counts as noticed instead of left out.
    AllSkippedCountsAsNoticed => ["carrick-ladder a_mistake_whose_tests_are_all_skipped_is_left_out"
        says "all-skipped mistake must not count as noticed"];
    /// Two players that both exit early with a non-zero error code count as agreement.
    InvalidOutcomeCountsAsEqual => ["carrick-ladder invalid_outcomes_never_count_as_agreement"
        says "both exited 12 must not count as agreement"];
    /// A sequence that stopped early on Linux < 7.0 counts as equal instead of not-compared-to-end.
    StoppedEarlyCountsAsEqual => ["carrick-ladder review::a_wrong_flag"
        says "stopped early must not count as equal"];
    /// Carrick's kernel stops, and a public log says with which seed and which steps.
    EverybodyReadsOfAStop => ["carrick-ladder nobody_reads_how_the_kernel_stopped"
        says "a public log has"];
    /// A public machine plays any list of random calls, and says which one stopped the kernel.
    AnySeedIsPlayedInPublic => ["carrick-ladder a_public_machine_plays_only_what_is_known"
        says "a public machine plays"];
    /// A list stops the kernel, and a public log says which one, with its calls.
    EverybodyReadsOfAList => ["carrick-ladder nobody_reads_which_list_stopped_the_kernel" says "a public log has"];
    /// Random calls that were never made count as calls that the kernel has stood.
    ARunThatTriesNothingIsGreen => ["carrick-ladder lists_that_try_nothing_are_red"
        says "a run without answers is green"];
    /// A night's first number stands in the public log as it is.
    EverybodyReadsTheFirstNumber => ["carrick-ladder night::the_first_number_is_for_whoever_has_the_key"
        says "the log has the number"] only_on "x86_64";
    /// The first number can't be encrypted, and the night goes on without the line.
    NobodyMissesTheLine => ["carrick-ladder night::no_number_without_its_line" says "it goes on without the line"] only_on "x86_64";
    /// Whoever sleeps in a read of their input is taken for one who waits forever. But its other end is still open somewhere, and goes soon.
    TheInputNeverEnds => ["carrick-ladder whoever_reads_their_input_doesnt_wait_forever" says "its input can still end"] only_on "x86_64";
    /// A public log has a difference with its number, and later the kernel stops at one that follows.
    ADifferenceIsSaidBeforeAStop => ["carrick-ladder night::a_stop_leaves_no_number_behind" says "the log has the number"] only_on "x86_64";
    /// An older Linux record is used even when running on Linux 7.0.
    OlderRecordOnAnyLinux => ["carrick-ladder older_linux_records_are_used_only_where_named"
        says "7.0 must use the main record"];
    /// `OlderLinuxVersion::try_new` accepts Linux 7.0 and later, allowing the main record to be shadowed.
    OlderLinuxAllowsSeven => ["carrick-ladder older_linux_records_are_used_only_where_named"
        says "7.0 must be refused"];
    /// `agrees` (`native::ask_case`) calls `record_of` directly instead of `record_of_on_linux`, ignoring older-Linux records.
    AgreesIgnoresOlderLinux => ["carrick-ladder older_linux_records_are_used_only_where_named"
        says "agrees must use the 6.12 record"];
    /// A test has a limit of its own and says that it came close. The runner keeps what a test says, so nobody hears of it.
    NobodyHearsTheTest => ["carrick-ladder whoever_comes_close_to_a_limit_says_so" says "what a test says itself"];
    /// A case that says something else as process 1 is asked as a child, and compared with what process 1 has said.
    ProcessOneIsNothingSpecial => ["carrick-ladder directly::tests::a_case_has_a_container_if_its_answer_depends_on_one"
        says "it asks about process 1"];
    /// Somebody starts one of our programs on their own machine's Linux, maybe as root, and nobody asks whether it may run there.
    AnybodyStartsAProgram => ["carrick-ladder directly::tests::away_from_github_nobody_gets_a_program_to_start"
        says "somebody may start"];
    /// A check that needs a program on this machine's Linux is left out, and its test is green without a word.
    NobodyHearsWhatIsLeftOut => ["carrick-ladder directly::tests::away_from_github_nobody_gets_a_program_to_start"
        says "nobody hears what is left out"];
    /// A program is asked for by the name of a case. So one that may never start does, if its case has a name of its own.
    ACaseHidesItsProgram => ["carrick-ladder directly::tests::away_from_github_nobody_gets_a_program_to_start"
        says "a case's name hides its program"];
    /// A case that asks what it finds at its start is never asked without an `execve` before it.
    NobodyAsksWithoutAnExecve => ["carrick-ladder directly::tests::who_asks_about_its_start_is_asked_without_an_execve_too"
        says "nobody asks about its start"];
    /// The root of every case can be written, and a program that asks what a root says on which nobody may write hears something else.
    EverybodyMayWriteTheRoot => ["carrick-ladder directly::tests::who_writes_its_root_has_a_container_in_each_form"
        says "hello may not write"];
    /// A case's tree in memory has no limit, so a program could fill the machine, and what it asks about a full one never comes.
    AMountHasNoLimit => ["carrick-ladder directly::tests::who_has_mounts_has_a_container_in_each_form"
        says "what Docker gets for mount_edges"];
    /// On a machine that runs programs without a container, a case with trees in memory has none either.
    TreesAreMountedInTheMachine => ["carrick-ladder native::every_case::no_tree_is_ever_mounted_in_the_machine"
        says "has no container, First"];
    /// Docker never hears of a container's limit on threads and processes, so a program finds none.
    ALimitIsNotPassedOn => ["carrick-ladder native::every_case::only_who_asks_for_it_gets_another_container"
        says "the limit of task_limit, First"];
    /// On a machine that runs programs without a container, a case with such a limit has none either, and nothing stops it.
    ALimitIsLeftToTheMachine => ["carrick-ladder native::every_case::nobody_asks_for_a_limit_without_a_container"
        says "task_limit has no container, First"];
    /// Every case finds a tree in memory, so what it says of its files isn't what its record was taken for.
    EveryCaseFindsATree => ["carrick-ladder native::every_case::only_who_asks_for_it_gets_another_container"
        says "gets [\"--tmpfs=/tmp\"]"];
    /// A program with a new record says something else as a child without an `execve`, and nobody minds.
    AChildMaySayAnything => ["carrick-ladder a_new_record_is_for_a_child_too"
        says "as a child it has a parent that is process 1"] only_on "x86_64";
    /// A file of the core names a crate of Linux's as Rust writes it, and only cargo's way is looked for.
    OneSpellingIsEnough => [
        "carrick-ladder apart::tests::each_way_to_name_linux_is_seen" says "whom this names: use carrick_linux_abi::Pid;",
        "carrick-ladder the_core_names_no_linux" says "names no crate of Linux's any more"];
    /// The runner and the image store stand on Linux, and the core gets their files too.
    WhateverIsntLinuxsIsTheCores => ["carrick-ladder apart::tests::a_new_crate_is_the_cores" says "whose is what"];
    /// Somebody asks for a tree by its type, and only questions by name are looked for.
    ATypeIsNoQuestion => ["carrick-ladder trees::tests::each_question_is_seen" says "what this asks"];
    /// A file of the core names Linux no more, and its line stays. Then it may do so again, and nobody hears of it.
    AStaleLineStays => ["carrick-ladder apart::tests::the_list_only_shrinks" says "take it off the list"];
    /// The kernel gets a second feature, which only tests switch on.
    AFeatureThatNobodyKnows => ["carrick-ladder features_are_all_known" says "a feature that nobody has looked at"];
    /// Somebody builds the kernel file with the feature that is for a personality's own models.
    TheKernelFileHasTheModel => ["carrick-ladder no_kernel_file_has_the_model" says "is built with carrick-model, which is for tests"];
    /// A line of the core asks for that feature with `cfg!`, and only attributes are looked at.
    OnlyAnAttributeAsks => ["carrick-ladder apart::tests::only_the_models_ask_for_their_feature" says "who asks here"];
    /// A crate of the core uses the runner in its tests, and Linux with it.
    TheCoreMayUseTheRunner => ["carrick-ladder apart::tests::only_a_list_of_mistakes_names_the_runner"
        says "whom crates/carrick-new/src/lib.rs names: use carrick_ladder::run;"];
    /// Somebody ends a run before its program is in the cgroup, and the program doesn't look once it's there.
    NobodyLooksAfterTheMove => ["carrick-ladder without_a_container_a_run_that_was_ended_never_begins"
        says "the program ran" only_on "github"] only_on "x86_64";
    /// The planted runner ignores a missing `--cfg carrick_planted` flag in `RUSTFLAGS`, so runtime kernel builds run unplanted.
    MissingPlantedFlagIgnored => ["carrick-ladder plant::tests::planted_rustflags_required"
        says "missing carrick_planted flag must be refused"];
    /// Prebuilt manifest loading ignores a commit SHA mismatch.
    WrongCommitIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "wrong commit must be refused"];
    /// Prebuilt manifest loading ignores a binary digest mismatch.
    WrongDigestIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "digest mismatch must be refused"];
    /// Prebuilt manifest loading skips verifying extra binaries (runner, kernels, large-frames, on-linux).
    MissingExtraIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "missing extra must be refused"];
    /// Prebuilt manifest loading skips checking that required kernels (`kernel-test`, `rows`, `memory`, `guest`, `peer`) are in `extras`.
    MissingRequiredKernelIgnored => ["carrick-ladder plant::tests::manifest_round_trip_and_verification"
        says "missing required kernel must be refused"];
    /// Empty `CARRICK_MISTAKES_PREBUILT_READ`/`WRITE` env var is treated as set instead of unset.
    EmptyPrebuiltVarCountsAsSet => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "empty prebuilt env var must count as unset"];
    /// Setting both `CARRICK_MISTAKES_PREBUILT_READ` and `CARRICK_MISTAKES_PREBUILT_WRITE` is accepted.
    BothPrebuiltVarsAllowed => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "both read and write must be refused"];
    /// `CARRICK_MISTAKES_PREBUILT_WRITE` is accepted alongside a part, lane, `--since`, `--near`, or `--all`.
    WriteWithFilterAllowed => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "write with filter args must be refused"];
    /// A mistakes run whose accounted count (`noticed + left_out`) is less than expected still passes.
    UntriedMistakesPass => ["carrick-ladder plant::tests::prebuilt_mode_refusals"
        says "untried mistakes must be refused"];
    /// `tiers` skips checking that `mistakes-build` writes the pack and `mistakes` reads it.
    MistakesPackWorkflowNotChecked => ["carrick-ladder workflow_pack_lines_are_checked"
        says "workflow without pack wiring must be refused"];
    /// `on-linux kill` skips checking whether the process is in the run's cgroup, so a process outside it is killed.
    KillOutsideCgroup => ["carrick-ladder without_a_container_kill_one_refuses_outside_or_gone"
        says "a live process outside the run's cgroup is refused" only_on "github"] only_on "x86_64";
    /// The runner tries a mistake that shows only on GitHub's machines anywhere, and there nobody can notice it.
    AnywhereIsGithub => ["carrick-ladder a_mistake_for_githubs_machines_is_left_out_elsewhere"
        says "who tried it?"];
    /// An arm64 test step is dropped from `checks.yml`, and the workflow check doesn't notice.
    AnArm64StepIsMissed => ["carrick-ladder part::tests::arm64_jobs_run_all_their_steps"
        says "dropped step must be noticed"];
    /// `on-linux kill` accepts a cgroup name like `.` or `..` that could leave the run's cgroup folder.
    AllowBadGroupName => ["carrick-ladder directly::tests::kill_one_refuses_bad_names_and_low_pids"
        says "bad cgroup name must be refused"];
    /// `on-linux kill` accepts process numbers below 2 (0 or 1).
    AllowLowPid => ["carrick-ladder directly::tests::kill_one_refuses_bad_names_and_low_pids"
        says "pid below 2 must be refused"];
    /// A law stays when nobody relies on it any more.
    ALawNeedsNoPlace => ["carrick-ladder a_law_has_a_place_and_somebody_shows_it" says "nobody relies on OLD any more"];
    /// A law names a planted mistake that isn't there, or a test.
    NobodyShowsALaw => ["carrick-ladder a_law_has_a_place_and_somebody_shows_it" says "which isn't there"];
    /// A law's planted mistake stops with another sentence, so it shows another law.
    AMistakeMaySayAnything => ["carrick-ladder a_law_has_a_place_and_somebody_shows_it" says "a test hears"];
    /// A reason is an empty text, or says only what is broken once more.
    AnEmptyReasonWillDo => ["carrick-ladder every_stop_gives_a_reason" says "this reason says nothing"];
    /// `stop`, `check` or `must` takes a bare text in a crate that gives its reasons.
    AStopNeedsNoReason => ["carrick-ladder every_stop_gives_a_reason" says "this stop gives no reason"];
    /// Somebody stops with `todo!` or `assert!`.
    OtherWaysToStopPass => ["carrick-ladder every_stop_gives_a_reason" says "this stops, and gives no reason"];
    /// An index that may stop the kernel has the same place as the sum that begins with it, and is taken for one.
    AnIndexPassesForASum => ["carrick-ladder an_index_doesnt_pass_for_a_sum" says "an index passes for a sum"];
    /// A sum in parentheses has the place of the parenthesis, and the reader looks only for the place of its first number.
    AParenthesisHidesASum => ["carrick-ladder a_parenthesis_belongs_to_what_is_in_it" says "a sum in parentheses is refused"];
    /// A crate without the promise has a function of its own called `because`, and is refused for that.
    AnyBecauseIsAReason => ["carrick-ladder a_crate_without_the_promise_may_use_the_names" says "nobody has promised anything here"];
    /// A function has `track_caller`, so the kernel has the place of its caller and not of its stop.
    TheCallersPlaceWillDo => ["carrick-ladder every_stop_gives_a_reason" says "`track_caller` hides where this stops"];
    /// A crate writes its promise a little differently, and is left out without a word.
    AnOddPromiseIsNone => ["carrick-ladder no_promise_is_lost" says "nobody hears of this promise"];
    /// The kernel can stop at a place that the reader of the sources has missed.
    NobodyLooksIntoTheKernel => ["carrick-ladder the_kernel_stops_only_where_somebody_says_why"
        says "nobody misses the reason at"];
    /// `is_in_group` matches a substring of a PID line instead of the whole line.
    MatchPidSubstring => ["carrick-ladder directly::tests::is_in_group_matches_whole_lines_only"
        says "prefix must not match"];
}
