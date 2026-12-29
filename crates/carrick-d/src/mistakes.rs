//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// An unknown word is skipped.
    AnUnknownWordIsIgnored => ["carrick-d an_unknown_word_is_refused" says "unknown word"];
    /// Counts for which a table had no room aren't said.
    ADropIsntShown => ["carrick-d what_had_no_room_is_said" says "counts without room"];
    /// A clause runs whatever its condition says.
    AConditionIsAlwaysTrue => ["carrick-d each_script_gives_its_right_answer" says "one CPU only"];
    /// Samples come in the order in which they were kept.
    SamplesArentSortedByTime => ["carrick-d each_script_gives_its_right_answer" says "samples by time"];
    /// The guest's ticks are taken for nanoseconds.
    CounterRateIsIgnored => ["carrick-d the_guests_clock_counts_in_its_own_ticks" says "the guest's clock"];
    /// Two clauses at the same tick run twice each.
    TwoTicksFireTwice => ["carrick-d each_script_gives_its_right_answer" says "two clauses at one tick"];
    /// `caller` is where the call comes back to, and that may be the next function.
    CallerIsOneByteOff => ["carrick-d each_script_gives_its_right_answer" says "the place of the call"];
    /// Only the innermost function is asked whether it waits for a lock. The compiler has put others into it.
    OnlyTheInnermostPlaceCounts => ["carrick-ladder each_instruction_of_the_locks_wait_counts_and_no_other_wait"
        says "CPUs that wait for a spinlock"];
    /// Ticks end with the last sample, and not with the looks.
    TicksStopAtTheLastSample => ["carrick-d ticks_go_on_without_samples" says "ticks after the last sample"];
    /// `profile-99` runs on looks of any rate, or of one that nobody knows.
    AnyRateWillDo => ["carrick-d looks_that_cant_answer_are_refused" says "another rate"];
    /// What was lost after the script was over counts, up to twice its time.
    LossesAfterTheEndCount => ["carrick-d what_is_lost_after_the_end_doesnt_count" says "lost until the end"];

    /// A tick has a CPU and a thread, and both are number 0.
    ATickIsOnCpuZero => ["carrick-d a_place_has_only_what_it_knows" says "no CPU there"];
    /// A CPU without a thread has thread 0, and so has one whose thread nobody could say.
    NoThreadIsNumberZero => ["carrick-d each_script_gives_its_right_answer" says "threads on CPUs"];
    /// Nobody asked who waits for a lock, and the answer says that nobody does.
    ACountThatNobodyMadeIsZero => ["carrick-d what_nobody_asked_isnt_in_the_answer" says "a count that nobody made"];
    /// Nobody looked at threads, and the answer says that none sleeps.
    NobodyLookedMeansNone => ["carrick-d looks_that_cant_answer_are_refused" says "nobody looked at threads"];
    /// The lock's `wait` can't be told from any other in this file, and the answer says that nobody waits.
    AFileWithoutLinesWillDo => ["carrick-ladder a_kernel_without_lines_cant_say_who_waits" says "a file without lines"];
    /// Whoever has the names of another kernel gets an answer all the same.
    NamesOfAnotherKernelWillDo => ["carrick-ladder names_of_another_kernel_are_refused" says "another kernel's names"];
    /// Tables come in the order in which they got their first row.
    TablesComeAsTheyFill => ["carrick-d each_script_gives_its_right_answer" says "tables in the script's order"];
    /// A table without a row is left out without a word.
    AnEmptyTableIsntSaid => ["carrick-d each_script_gives_its_right_answer" says "an empty table"];
    /// Lost CPUs are shown as a share of CPUs and threads together.
    OneShareForCpusAndThreads => ["carrick-d each_kind_has_its_own_share" says "a share of CPUs alone"];
    /// `tick-010ms` comes every 8 ms.
    ALeadingZeroIsOctal => ["carrick-d a_number_in_a_name_has_no_leading_zero" says "a zero in front"];

    /// A CPU that runs a program counts as idle.
    ACpuInAProgramIsIdle => ["carrick-d each_script_gives_its_right_answer" says "idle CPUs"];
    /// `threads:::*` finds only those that sleep.
    ReadyThreadsAreForgotten => ["carrick-d each_script_gives_its_right_answer" says "all threads"];
    /// Threads that wait for a CPU count as sleeping ones.
    ReadyThreadsSleep => ["carrick-d each_script_gives_its_right_answer" says "sleeping threads"];
    /// The length is that of all looks, although the script was over long before.
    TheLengthGoesOnAfterTheEnd => ["carrick-d what_is_lost_after_the_end_doesnt_count" says "the length until exit()"];
    /// There were more threads than anybody counted, and a share is shown all the same.
    AShareOfWhatNobodyCounted => ["carrick-d no_share_of_what_nobody_counted" says "too many threads"];
    /// A list of threads that is damaged is said to have changed.
    ADamagedListHasChanged => ["carrick-d no_share_of_what_nobody_counted" says "a damaged list"];
    /// A thread that has a CPU counts as one that waits for it.
    WhoeverHasACpuIsReady => ["carrick-d whoever_has_a_cpu_is_only_counted" says "threads on no CPU"];
    /// CPUs that were too late are called "not running".
    LateCpusArentRunning => ["carrick-d each_kind_has_its_own_share" says "why CPUs were lost"];
    /// Whoever reads a text that was cut isn't told.
    CutTextIsntSaid => ["carrick-d what_had_no_room_is_said" says "text without room"];
    /// The rate that was wanted is shown as the one that was reached.
    TheRateThatWasWantedWasReached => ["carrick-d each_rate_is_said" says "the rate that was reached"];
    /// A script that was stopped looks as if it had come to its end.
    TheTimeLimitIsntSaid => ["carrick-d a_script_that_was_stopped_says_so" says "the time limit"];
    /// `%x` writes no more than 32 bits, so an address loses its upper half.
    HexIsCutTo32Bits => ["carrick-d each_script_gives_its_right_answer" says "the place of the call"];
    /// Two numbers of 64 bits make one that has no room, and what is left of it is shown.
    AWideSumLosesBits => ["carrick-d a_wide_sum_that_doesnt_fit_is_an_error" says "too big for 64 bits"];
    /// A remainder by 0 is 0, for numbers of 64 bits.
    AWideRemainderByZeroIsZero => ["carrick-d each_script_gives_its_right_answer" says "a remainder by zero"];
    /// Numbers without a sign are compared as if they had one.
    NumbersWithoutASignHaveOne => ["carrick-d each_script_gives_its_right_answer" says "next to a number without a sign"];
    /// Keys of 64 bits below 0 come before the others.
    WideKeysBelowZeroComeFirst => ["carrick-d wide_keys_below_zero_come_last" says "the order of keys"];
    /// A CPU's number that doesn't fit into an `int` becomes 0.
    ACpuThatIsTooBigIsZero => ["carrick-d a_cpu_with_too_big_a_number_isnt_cpu_0" says "a CPU's number"];

    /// `END` has an `exit()` too, and so nobody hears that the time was up.
    AnExitInEndHidesTheLimit => ["carrick-d what_a_script_does_changes_nothing_of_the_run" says "the time limit"];
    /// The limit counts from when the guest's clock began, and not from when somebody began to look.
    TheLimitCountsFromZero => ["carrick-d the_limit_counts_from_the_first_look" says "the time limit"];
    /// The limit isn't said if anything was printed.
    TheTimeLimitIsntSaidBesideText => ["carrick-d what_a_script_does_changes_nothing_of_the_run" says "the limit is said"];
    /// Whether a CPU waited isn't counted if the script ended at that sample.
    TheLastSampleDoesntWait => ["carrick-ladder whoever_waits_counts_also_when_the_script_ends_there" says "who waited until then"];
    /// One CPU of a running machine waits for the kernel's lock all the time, and `lock:::waits` counts nobody.
    NobodyWaitsForALock => ["carrick-ladder at_the_cpus::scripts_say_who_waits_on_a_running_machine" says "a script and `waiters`"];
    /// Two counts in one clause, and its place came twice as often.
    AClauseCountsForEachOfItsCounts => ["carrick-d a_clause_counts_once_for_each_event" says "how often its place came"];
    /// The script ended before this clause's turn, and the answer says that its place never came.
    WhoseTurnNeverCameIsntCounted => ["carrick-d a_clause_counts_once_for_each_event" says "before its turn"];
    /// There were threads in three rounds, and somebody says that there was one.
    AnyNumberOfRoundsWillDo => ["carrick-d rounds_of_threads_fit_the_looks" says "so many rounds"];
    /// Far too few rounds of threads, and no warning.
    TooFewRoundsOfThreadsArentSaid => ["carrick-d each_rate_is_said" says "too few rounds of threads"];
    /// For programs, a rate that nobody knows is 0.
    JsonMakesARateOfNothing => ["carrick-d what_isnt_known_is_null_for_programs" says "a rate"];
    /// So is a length.
    JsonMakesALengthOfNothing => ["carrick-d what_isnt_known_is_null_for_programs" says "a length"];
    /// So is a total of what was missed.
    JsonMakesATotalOfNothing => ["carrick-d what_isnt_known_is_null_for_programs" says "a total"];
    /// `tick-7` comes every seven seconds, and not seven times a second.
    APlainTickIsInSeconds => ["carrick-d each_word_for_a_time_means_what_it_says" says "tick-7"];
    /// `tick-1m` comes every millisecond.
    AMinuteIsAMillisecond => ["carrick-d each_word_for_a_time_means_what_it_says" says "tick-1m"];

    /// Two of D's `int` make a number of 64 bits, and `dtrace` shows another one.
    AnIntHas64Bits => ["carrick-d an_int_has_32_bits" says "too big for an int"];
    /// `timestamp` in `END` is that of the last sample.
    EndHasTheLastSamplesTime => ["carrick-d what_is_lost_after_the_end_doesnt_count" says "the time of END"];
    /// The end of a line, and a backslash with an n after it.
    TwoTextsLookTheSame => ["carrick-d a_text_does_nothing_to_a_terminal" says "two texts"];
    /// `%c` with 27 begins an order to the terminal.
    ANumberMakesAControlCharacter => ["carrick-d a_text_does_nothing_to_a_terminal" says "a number"];
    /// A clause's turn would have come twice after the end, at one sample, and the answer says once.
    OnlyOneTurnIsOver => ["carrick-ladder whoever_waits_counts_also_when_the_script_ends_there" says "both of its turns"];
    /// The host's clock and the guest's counter differ a little, and a true number of rounds is refused.
    TheTwoClocksAreOne => ["carrick-d a_faster_clock_is_no_wrong_number" says "two clocks"];
    /// `%c` with 155 does the same on some terminals.
    AControlCharacterAbove127IsRaw => ["carrick-d a_text_does_nothing_to_a_terminal" says "above 127"];
}
