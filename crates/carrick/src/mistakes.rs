//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A reply lies in RAM, and nobody wakes the CPU that waits for it.
    ReplyDoesntInterrupt => ["carrick each_slot_is_answered_once" says "it is still waiting for the kernel"] only_waits 0;
    /// Somebody wakes a CPU then, but always the first one.
    ReplyWakesTheFirst => ["carrick a_reply_wakes_the_cpu_that_asked"
        says "it is still waiting for the kernel"] only_waits 0;
    /// The kernel hears that there is an answer before that is in its slot.
    AnswerAfterPush => [
        "carrick link::tests::each_answer_comes_once_and_whole" says "not every answer comes once and whole",
        "carrick-ladder the_first_line" says "the host sent a command that makes no sense"];
    /// The host writes a command over what was code, and a soft CPU doesn't hear of it.
    FillTellsNobody => ["carrick link::tests::whoever_listens_hears_what_is_filled"
        says "it is filled, and nobody hears of it"];
    /// Two threads answer the same CPU at once.
    TwoSendersNoLock => ["carrick link::tests::each_answer_comes_once_and_whole"
        says "not every answer comes once and whole"];
    /// The kernel has a slot back and sends it again, and the host still has it down as out.
    SlotGivenBackLate => ["carrick link::tests::a_slot_may_come_again_at_once"
        says "the slot isn't back yet"] only_waits 1;
    /// A slot that makes no sense gets an error for an answer, and the machine goes on.
    SlotNotChecked => ["carrick a_malformed_slot_stops_the_machine" says "the machine went on"];
    /// The kernel sends a slot whose answer is still to come, and it is taken once more.
    SlotTakenTwice => ["carrick a_malformed_slot_stops_the_machine" says "a slot that is out: the kernel on CPU"];
    /// The kernel sends more and more while the host looks, and the host goes on looking.
    RingNeverEnds => ["carrick a_kernel_that_never_stops_sending" says "it is still waiting for the kernel"] only_waits 2;
    /// The host forgets a request, and the kernel hears that all is well.
    DroppedReplyIsGood => ["carrick api::tests::a_dropped_reply_is_an_error" says "a command of another length"];
    /// All CPUs' threads have ended, and nobody asks why there never was a CPU.
    FailureNotLookedAt => ["carrick a_cpu_that_cant_be_made_is_an_error" says "nobody said why"];
    /// A program that prints for ever fills up the host's memory.
    KeepsEverything => ["carrick a_program_that_prints_for_ever" says "a thousand times, and nobody has refused it"];
    /// What a program wrote is cut, and whoever reads it doesn't hear of that.
    CutInSilence => ["carrick a_program_that_prints_for_ever" says "nobody says that it is cut"];
    /// The machine is on its way out, and the host still does all that its kernel has sent.
    FloodGoesOn => ["carrick api::tests::a_flood_ends_with_the_machine" says "so many bytes came after the end"];
    /// One long copy holds up everybody who wants something from the machine.
    CopiesUnderTheLock => ["carrick api::tests::a_long_copy_holds_up_nobody" says "it is still waiting for the kernel"] only_waits 0;
    /// A stream is closed while its last bytes are still being copied, and the kernel hears of that first.
    CloseOvertakesSend => ["carrick jobs::tests::a_close_waits_for_the_bytes" says "it was closed before its bytes came"];
    /// A stream is closed while a request about it is still on its way, and the host forgets it all the same.
    ClosesBeforeAllHasCome => ["carrick jobs::tests::a_close_says_how_many_came_before_it"
        says "1 have come, and it says 2"];
    /// The kernel closes a stream and has forgotten a request about it, and nobody tells it.
    ACloseMayForgetSome => [
        "carrick jobs::tests::a_close_says_how_many_came_before_it" says "2 have come, and it says 1",
        "carrick a_malformed_slot_stops_the_machine" says "closing after more than it says: the machine went on"];
    /// The host counts the `Close` among the requests that came before it, and refuses a kernel that has counted right. Whoever waits
    /// for that close has to hear of it.
    ACloseCountsItself => ["carrick jobs::tests::a_close_waits_for_the_bytes" says "nobody told it"];
    /// The host forgets to count a `Recv`. Then it waits for one that has come long ago.
    ARecvDoesntCount => ["carrick jobs::tests::a_close_says_how_many_came_before_it"
        says "it waits after an `Open` and a `Recv`"];
    /// The kernel closes an input and then asks for more, and the host does as if it had counted that one.
    ARecvAfterTheLast => ["carrick jobs::tests::a_close_beside_a_recv_that_copies"
        says "a `Recv` that the `Close` didn't count"];
    /// The same for an input. There it's no mistake of the kernel's: its `Recv` may be in another CPU's outbox.
    AnInputClosesBeforeAllHasCome => ["carrick jobs::tests::a_close_waits_for_a_recv_that_is_still_to_come"
        says "the stream is gone, and a `Recv` is to come"];
    /// The host has seen every request of an input, and answered it. It waits for one more, which never comes.
    ACloseWaitsForAnAnswerOnItsWay => ["carrick jobs::tests::an_input_closes_at_once_or_waits_or_is_nonsense"
        says "0 are missing"];
    /// The host is just bringing bytes for a program, and the kernel hears first that the stream is closed.
    TheCloseIsAnsweredFirst => ["carrick jobs::tests::a_close_beside_a_recv_that_copies" says "nobody told it"] only_waits 0;
    /// The free part of a ring goes on where the ring begins, and nothing comes there.
    OnlyToTheEndOfTheRing => ["carrick jobs::tests::bytes_that_are_here_already" says "left: (1, 10, None)"];
    /// A program is over, and so is its machine. To kill it, the host waits for the kernel all the same.
    KillsWhatIsOver => [
        "carrick-ladder a_kill_for_a_program_that_is_over" says "it's over already",
        "carrick jobs::tests::whoever_is_over_needs_no_kill" says "it's over already"];
    /// The kernel has got the kill, and may not have carried it out yet.
    KillReturnsTooEarly => ["carrick jobs::tests::a_kill_returns_once_it_is_done"
        says "the kernel hasn't carried it out yet"];
    /// The kernel has got it, and may not have told the program yet.
    AnAskReturnsTooEarly => ["carrick jobs::tests::an_ask_returns_once_it_is_done"
        says "the kernel hasn't carried it out yet"];
    /// A program has been asked once, and is never asked again.
    ASecondAskIsForgotten => ["carrick jobs::tests::an_ask_that_is_late_is_heard_and_so_is_the_next" says "an ask is lost"];
    /// The machine is to stop, and its programs may go on for a while. Nobody can end them sooner.
    NoKillInTheGrace => ["carrick-ladder a_kill_ends_the_grace" says "it can still be killed"];
    /// The thread for the pipes looks for work first, and empties what wakes it after that. So what came in between
    /// waits for the next one.
    LooksBeforeItEmpties => ["carrick reactor::tests::nothing_is_left_lying" says "nobody answers"] only_waits 1;
    /// The host answers for what was there when the kernel asked. The kernel has to ask again for what came meanwhile.
    LooksOnlyOnce => ["carrick reactor::tests::what_comes_meanwhile_needs_no_request" says "it doesn't look again"];
    /// A program writes for ever, and the host answers only once nothing more is there. Another one that waits for room
    /// in the same stream gets none.
    ABatchNeverEnds => ["carrick reactor::tests::a_batch_ends_after_half_a_ring" says "nobody else ever gets a turn"];
    /// The host looks at how much has gone, and never at how often it has looked. A program that writes one byte at a time
    /// keeps it from all other pipes.
    NobodyCountsTheLooks => ["carrick reactor::tests::a_batch_ends_after_so_many_looks"
        says "so many writes, and nobody else had a turn"];
    /// A pipe is full, and the kernel doesn't hear of what went before that. Perhaps those were a program's last words,
    /// and it has long ended.
    AnAnswerWaitsForAReader => ["carrick reactor::tests::what_has_gone_waits_for_no_reader" says "nobody answers"] only_waits 1;
    /// Our own output blocks, and it goes the way of a pipe: whoever writes it looks for more before the answer, and hangs.
    OurOutputIsAPipe => ["carrick process::a_line_that_has_gone_waits_for_no_other" says "it is still waiting"] only_waits 0;
    /// The kernel says that more has come than its ring holds. The host stops looking, and goes on with it.
    NonsenseIsJustNoMore => ["carrick reactor::tests::nonsense_at_a_later_look_ends_the_machine"
        says "it goes on with such a kernel"];
    /// Our end of a pipe blocks, so one program's slow reader holds up all others.
    FullPipeStopsEverybody => ["carrick output::a_full_pipe_stops_one_program" says "it is still waiting for the kernel"] only_waits 0;
    /// Whenever anything happens, the host copies all that waits for a full pipe, only to find that it's still full.
    TriesWhatIsFull => ["carrick reactor::tests::a_full_pipe_is_tried_once" says "copies, and nobody has read"];
    /// Somebody has read from a pipe that was full, and the host goes on as if it were full.
    FullForEver => ["carrick reactor::tests::a_full_pipe_is_tried_once" says "nobody answers"] only_waits 1;
    /// Nobody waits for a full pipe any more, and the host copies each piece for it before it refuses that. One that is
    /// small enough may even go, behind a gap.
    TriesAllThatIsRefused => ["carrick reactor::tests::once_let_go_one_try_is_enough"
        says "copies for a pipe that is full"];
    /// Somebody gives up on a machine, and nobody knows what everybody waited for.
    NobodySaysHowItStood => ["carrick-ladder whoever_gives_up_hears_how_it_stood" says "nobody says"];
    /// The kernel rings, and nothing of it gets to us. The hypervisor of a Mac did that once (#5233).
    ABellIsLost => ["carrick-ladder the_first_line" says "the kernel rang 1 time, and we heard 0"] only_waits 0;
    /// Whoever gives up hears how much older each note is than the last one. If all CPUs have slept for half a minute, that looks
    /// like a machine that was busy just now.
    AgesCountFromTheLastNote => ["carrick-ladder whoever_gives_up_hears_how_it_stood" says "the last note is as old as that"];
    /// A test that may hang watches its machine, and the machine lives for as long as the test.
    AWatchKeepsTheMachine => ["carrick shutdown_joins_every_thread" says "after the last clone went"];
    /// The machine ends just when somebody has made room in a pipe, and the host doesn't look again.
    TheEndTrustsTheLastTry => ["carrick reactor::tests::the_end_tries_once_more" says "there was room, and it's lost"];
    /// The kernel closes a stream with bytes still on their way, and its answer waits for whoever reads them.
    CloseWaitsForAReader => ["carrick reactor::tests::a_close_waits_for_no_reader" says "nobody answers"] only_waits 1;
    /// A killed program has filled its pipe, and its end waits until somebody reads that.
    TheDeadWaitForAReader => ["carrick output::a_kill_waits_for_no_reader" says "it is still waiting for the kernel"] only_waits 0;
    /// A program is killed, and what it wrote to our standard output before that is lost in silence.
    AKillCutsWhatWasLent => ["carrick process::a_kill_loses_nothing_that_goes_to_our_own_output"
        says "the kill has cut its last bytes"];
    /// One program is killed, and all others hear that nobody reads their pipes any more.
    AKillLetsGoOfAll => ["carrick jobs::tests::a_kill_is_for_one_and_a_stop_for_each" says "the others go on"];
    /// The machine stops, and only the first of its programs is killed before that.
    AStopKillsOne => ["carrick jobs::tests::a_kill_is_for_one_and_a_stop_for_each"
        says "each is killed before the stop"];
    /// The host can't write to a pipe, and because its reader is still there, nobody says that something is missing.
    OnlyAReaderThatGoesIsALoss => ["carrick reactor::tests::a_write_that_fails_is_a_loss"
        says "nobody says that it is lost"];
    /// The machine stops, and its programs hear that nobody reads their pipes, perhaps before the kernel ends them. So
    /// they go by themselves.
    StopKillsNobody => ["carrick jobs::tests::the_kernel_ends_a_program_before_its_pipe_goes"
        says "only after a kill the kernel says that it's done"];
    /// A thread of ours panics, and nobody hears of it. So the machine goes on without it.
    PanicsInSilence => ["carrick api::tests::a_panic_on_any_thread_is_an_error"
        says "it is still waiting for the kernel"] only_waits 0;
    /// The thread for the pipes has panicked, and with it goes what was still to be written.
    DroppedInSilence => ["carrick reactor::tests::a_panic_loses_nothing_in_silence"
        says "nobody says that it is lost"];
    /// The thread for our own output has panicked, and whoever has something in its line waits for it.
    AnOrphanedLine => ["carrick stdio::tests::a_panic_holds_up_nobody" says "nobody answers"] only_waits 1;
    /// The last CPU's thread panics before it has told anybody that the machine is over. So everybody waits for ever.
    NobodyCatchesTheLastStep => ["carrick jobs::tests::a_panic_in_the_last_step_is_heard" says "nobody told it"] only_waits 0;
    /// Every CPU has left, and what didn't fit into a pipe is lost in silence.
    TheEndLetsGoOfNobody => ["carrick jobs::tests::the_end_of_the_machine_lets_go_of_every_pipe"
        says "it waits for whoever reads it"];
    /// The machine should stop, and still waits for whoever reads a pipe.
    NobodyHurries => ["carrick output::a_stop_waits_for_no_reader" says "it is still waiting for the kernel"] only_waits 0;
    /// Whoever reads a pipe waits for ever once the machine has gone.
    ReadersFindNoEnd => ["carrick output::a_reader_hears_that_the_machine_has_gone"
        says "it is still waiting for the kernel"] only_waits 0;
    /// Nobody has taken the program's pipe, and we wait for its end before we read it.
    NobodyReadsAndNobodyKnows => ["carrick output::whoever_waits_for_the_output_gets_all_of_it"
        says "it is still waiting for the kernel"] only_waits 0;
    /// Whoever waits for the output wants to see the end of the pipe too, though the program is over. A child that was
    /// forked may have that pipe for as long as it lives.
    WaitsForThePipesEnd => ["carrick process::a_forked_child_holds_up_nobody" says "it is still waiting"] only_waits 1;
    /// They hear of the machine's end, and not of the program's.
    ReadersMissTheProgramsEnd => ["carrick jobs::tests::a_reader_hears_that_it_is_over"
        says "nobody says that the program is over"];
    /// They hear of the program's end, and not of the machine's.
    ReadersMissTheMachinesEnd => ["carrick jobs::tests::a_reader_hears_that_it_is_over"
        says "nobody says that the machine is over"];
    /// They look into the pipe first, and then whether it's over. So what came in between stays there.
    OverAfterTheLastLook => ["carrick reactor::tests::whatever_came_before_the_end_is_read" says "stay there"];
    /// The machine is over, and the last words of its programs aren't in their pipes yet.
    OverBeforeTheLastWords => ["carrick jobs::tests::the_last_words_come_before_the_end"
        says "it's over before its last words have gone"];
    /// Nobody will ever read a pipe, and its program waits for that all the same, because a forked child has it too.
    WaitsForWhoeverHasGone => ["carrick process::a_forked_child_holds_up_nobody" says "it is still waiting"] only_waits 0;
    /// The kernel hears that nobody takes the rest of a program's output, and whoever reads it doesn't.
    LostInSilence => [
        "carrick output::a_stop_cuts_no_output_in_silence" says "nobody says that it is cut",
        "carrick-ladder a_kill_beside_a_reader" says "in silence",
        "carrick-ladder kill_then_wait_with_unread_output" says "nobody says that it is cut"];
    /// The thread for the pipes ends only once nobody has the other end of what wakes it. A child that was forked may
    /// have that for as long as it lives.
    AChildHoldsUpTheEnd => ["carrick process::a_forked_child_holds_up_nobody" says "it is still waiting"] only_waits 0;
    /// A pipe is full, and its thread asks again and again whether there is room.
    PipesNeverSleep => ["carrick process::whoever_waits_for_a_reader_sleeps" says "somebody never sleeps"];
    /// Nobody has written yet what a program wants to read, and the thread asks again and again.
    AnInputNeverSleeps => ["carrick process::whoever_waits_for_a_reader_sleeps" says "somebody never sleeps"];
    /// Our end of a program's input blocks. So one that waits for its bytes holds up every other pipe.
    EmptyPipeStopsEverybody => ["carrick reactor::tests::an_empty_pipe_stops_nobody_else" says "nobody answers"] only_waits 1;
    /// Somebody has written at last, and nobody looks.
    DryForEver => ["carrick reactor::tests::an_empty_pipe_stops_nobody_else" says "nobody answers"] only_waits 1;
    /// The kernel has closed a program's input, and whoever writes there isn't told.
    TheInputStaysOpen => ["carrick reactor::tests::a_hang_up_cuts_a_recv" says "somebody still has it"];
    /// A program waits for the end of an input that nobody has taken, and `wait` waits for the program.
    NobodyEndsTheInput => ["carrick whoever_waits_ends_the_input" says "it is still waiting for the kernel"] only_waits 0;
    /// A read of this process's input hangs, and the kernel waits for it though the program has gone.
    AHangingReadHoldsTheMachine => ["carrick tap::tests::a_read_that_hangs_can_be_cut" says "nobody answers"] only_waits 1;
    /// It hangs when the machine is over, and `shutdown` says that all is well.
    AHangingReadInSilence => ["carrick tap::tests::a_read_that_hangs_is_no_secret" says "nobody hears that it hangs"];
    /// Something was read for a program that has gone meanwhile, and nobody else gets it.
    AKillTakesTheInput => ["carrick tap::tests::a_read_that_hangs_can_be_cut" says "whose bytes they are"];
    /// It doesn't fit into the next program's ring, and what is over is thrown away.
    TheRestIsLost => ["carrick tap::tests::the_rest_comes_in_pieces" says "left:"];
    /// Somebody types a line when our program is over, and we take it from whoever reads next.
    TakesWhatNobodyWants => ["carrick tap::tests::a_wait_can_be_cut" says "it's left alone"];
    /// The kernel hears that an input is closed, and then that it has got bytes.
    TheCloseOvertakesTheBytes => ["carrick tap::tests::a_close_comes_after_the_bytes" says "left:"];
    /// The kernel has its bytes and has asked for more, when it closes an input. Nobody answers that, and the machine never stops.
    ACloseSeesOnlyTheFirst => ["carrick tap::tests::a_close_cuts_whoever_asked_again" says "nobody answers the second one"];
    /// Two requests wait for bytes of one input when it is closed, and only the first one is answered.
    ACloseCutsOne => ["carrick tap::tests::a_close_cuts_all_that_wait" says "left: (3, 0, None)"];
    /// Two programs wait on the same lent input, `poll` reports only the second ready, and the second gets the bytes first.
    TheSecondGetsItFirst => ["carrick tap::tests::the_second_descriptor_serves_the_first" says "the second in line got it first"];
    /// Two descriptors that only share a device and inode number, such as two `/dev/ptmx` masters or `eventfd`s, are taken for one input.
    SharedInodesAreOne => [
        "carrick stdio::tests::files_that_share_an_inode_are_not_one" says "different files with the same inode look like one",
        "carrick tap::tests::leftover_bytes_dont_cross_shared_inodes" says "another input with the same inode got its leftover bytes"];
    /// Leftover bytes from a second lent input overwrite those kept for the first.
    OneRestForAllInputs => ["carrick tap::tests::two_inputs_each_keep_their_own_rest" says "each input keeps its own leftover bytes"];
    /// Choosing which waiting program gets bytes next asks the host about waiting descriptors.
    AsksHostForEachWaiter => ["carrick tap::tests::choosing_who_is_next_makes_no_host_call" says "choosing who is next asked the host for waiting descriptors"];
    /// Outputs follow the strict input rule, splitting `> log 2>&1` on a Mac or `>> log 2>> log` into two streams.
    OutputsUseStrictRule => ["carrick stdio::tests::outputs_to_one_file_are_one_stream" says "outputs to the same file became two streams"];
    /// Every round starts from the smallest `InputId`, so an earlier ready input starves later ones.
    FirstInputAlwaysWins => ["carrick tap::tests::inputs_take_fair_turns" says "the first input took every turn before the second"];
    /// Only the first waiter of each lent input is passed to `poll`, so an earlier reader of a named pipe misses its end behind a later open.
    OnlyFrontWaiterIsPolled => ["carrick tap::tests::whoever_waits_behind_is_asked_about_too"
        says "an earlier reader of a named pipe missed its end"];
    /// Leftover bytes are capped at 16 across active and dormant inputs alike, evicting by age even when a program still waits for them.
    ActiveInputLosesItsRest => ["carrick tap::tests::active_inputs_keep_their_leftover_bytes_past_sixteen"
        says "a live input lost its leftover bytes"];
    /// A read that returns `WouldBlock` does not advance the round-robin turn, letting that input starve later ones.
    WouldBlockKeepsTurn => ["carrick tap::tests::a_wouldblock_read_moves_the_turn_on"
        says "WouldBlock kept the turn and starved the next input"];
    /// A second `Recv` of an input comes beside the first, and the host takes it.
    TwoRecvsAtOnce => ["carrick jobs::tests::a_second_recv_beside_the_first" says "two are out at once",
        "carrick a_wrong_word_about_an_input_stops_the_machine" says "asking twice: the machine went on"];
    /// A program is over, and what it was lent stays open until the kernel's `Close`.
    TheEndLeavesItLent => ["carrick jobs::tests::the_end_of_a_program_closes_what_it_was_lent" says "it still waits"];
    /// The host cuts a `Recv` at a program's end, and another CPU's `Close` is answered before that one.
    TheEndForgetsTheClose => ["carrick jobs::tests::a_close_beside_the_end_of_the_program" says "nobody told it"] only_waits 0;
    /// What waited at the end is answered, and a `Recv` that comes later is served.
    ALateRecvIsServed => ["carrick jobs::tests::the_end_of_a_program_closes_what_it_was_lent"
        says "it is closed by now"];
    /// Bytes are read into a program's memory, and a soft CPU doesn't hear of it. It goes on with code that isn't there any more.
    AReadTellsNobody => ["carrick link::tests::whoever_listens_hears_what_is_read" says "who hears of it"];
    /// So does the thread that writes to this process's own output, if that never blocks.
    LentNeverSleeps => ["carrick process::whoever_waits_for_a_reader_sleeps" says "somebody never sleeps"];
    /// What the kernel sent just before it broke is thrown away, though there is room for it.
    LastWordsAreLost => ["carrick reactor::tests::the_last_words_still_go" says "are lost"];
    /// A write to this process's own output hangs, and the kernel waits for it though the machine should stop.
    CutWaitsForTheWrite => ["carrick process::a_slow_lent_descriptor_stops_nothing_else" says "it is still waiting"] only_waits 0;
    /// Without asking the kernel, the machine ends. And then it waits until somebody has taken a lent write.
    TheEndWaitsForAHang => ["carrick process::two_writes_that_hang_hold_up_nobody" says "it is still waiting"] only_waits 0;
    /// The machine has gone, and all of its memory stays for as long as a write hangs.
    AHangKeepsTheMemory => ["carrick process::a_slow_lent_descriptor_stops_nothing_else" says "guest memory is still there",
        "carrick stdio::tests::a_write_that_hangs_can_be_cut" says "guest memory is still there"];
    /// A write is cut before its bytes are copied. The kernel uses their place again, and we write what is there now.
    WritesWhatWasCut => ["carrick stdio::tests::a_cut_just_before_the_copy" says "somebody else's bytes"];
    /// Who reads our own output has no time any more once the machine is to stop.
    NoSecondGrace => ["carrick process::a_late_reader_gets_all_of_it" says "nobody had time to read the rest"];
    /// The kernel hears that it can't close a stream, because the machine is about to stop. It gives up then.
    CutRefusesAClose => ["carrick stdio::tests::a_write_that_hangs_can_be_cut" says "a close always works"];
    /// A `Close` of a lent output with nothing in line stands behind another stream's write.
    CloseStandsBehindOtherStreams => [
        "carrick stdio::tests::a_close_passes_another_streams_stuck_write"
            says "a close with nothing in line waits behind another stream"];
    /// A `Close` of a lent output is answered before that stream's own write has gone out.
    CloseOvertakesOwnWrite => [
        "carrick stdio::tests::a_close_waits_for_its_own_stuck_write"
            says "a close passed its own stuck write"];
    /// Standard output and error go to one place in two streams, and overtake each other there.
    OnePlaceTwoStreams => ["carrick process::two_names_of_one_place_are_one_offer" says "somebody offers 2"];
    /// A thread of ours still hangs in a write, and `shutdown` says that all is well.
    StuckInSilence => ["carrick process::a_slow_lent_descriptor_stops_nothing_else" says "nobody hears that a thread hangs"];
    /// One of our threads takes a signal that was sent to this process.
    OurThreadsTakeSignals => ["carrick process::no_signal_comes_to_our_threads" says "a thread of ours took it"];
    /// The machine has ended, and a thread of ours still asks the embedder what time it is.
    TheClocksThreadStays => ["carrick nobody_asks_for_the_time_after_the_end" says "a thread still has the embedder's clock"];
    /// The clock's thread can't start, and the machine starts without it anyway.
    NoClockThreadIsFine => ["carrick api::tests::a_machine_without_a_clock_thread_stops"
        says "a machine started without its clock thread"];
    /// Somebody sets the host's clock, or a laptop sleeps, and the machine never hears of it.
    NobodySetsTheClock => ["carrick-ladder a_program_sees_that_somebody_has_set_the_clock" says "the clock was set an hour ahead"];
    /// The host writes a new wall-clock setting, and never tells the kernel to wake its sleepers.
    HostTellsNobodyOfWallJump => ["carrick-ladder a_wall_sleeper_wakes_when_the_host_moves_the_clock"
        says "a wall sleeper did not wake after the host moved the clock"];
    /// The host moves the wall clock while another command is on its way, and the board forgets it.
    BoardForgetsWallJump => ["carrick jobs::tests::wall_clock_change_waits_for_next_command"
        says "board forgot a pending wall-clock change"];
    /// The embedder gives up on a kernel that says nothing, and then waits for it.
    GivingUpWaitsForTheKernel => ["carrick giving_up_ends_every_wait" says "it is still waiting for the kernel"] only_waits 0;
    /// Two give up at once, and the second goes on while threads of the machine are still there.
    SecondDoesntWait => ["carrick api::tests::the_second_to_give_up_waits_too" says "a thread is left"];
    /// The second goes on while the first still waits for the thread of a lent stream.
    SecondLeavesALentStream => ["carrick api::tests::the_second_waits_for_a_lent_stream_too"
        says "the thread of a lent stream is left"];
    /// The machine is over without one of its CPUs. That one comes back with a request for a command, and gets a program to start.
    ALateCpuTakesALaunch => ["carrick jobs::tests::nothing_starts_after_the_end" says "a program starts after the end"];
    /// A kernel that never asks for a program keeps the embedder for ever.
    StartHasNoEnd => ["carrick api::tests::a_machine_has_until_then_to_start" says "it is still waiting for the kernel"] only_waits 0;
    /// Each launch maps its image once more. With enough programs, the machine has no room for images any more.
    AnImageIsMappedTwice => ["carrick api::tests::one_image_is_mapped_once" says "the same image is there twice"];
    /// Somebody has changed a file that the machine has mapped, and the next program starts from it all the same.
    ALongerFileIsTheSame => ["carrick api::tests::a_file_that_has_changed_is_an_error" says "it has another length, and is taken"];
    /// The kernel hears of an image that isn't there yet, and a program looks into it.
    TheCommandGoesFirst => ["carrick-ladder a_program_reads_its_image" says "where there is nothing"] only_on "x86_64";
    /// Half of a machine's seed is always zero.
    HalfASeed => ["carrick api::tests::every_byte_of_a_seed_is_random" says "of a seed is always 0"];
    /// On a Mac, waiting for descriptors uses `poll`, which never hears the end of a named pipe.
    MacUsesPoll => [
        "carrick reactor::tests::until_ready_hears_a_named_pipes_end" says "named pipe's end",
        "carrick tap::tests::a_named_pipes_end_is_heard_before_and_during_a_read" says "named pipe's end",
        "carrick tap::tests::a_named_pipes_end_reaches_earlier_waiters_behind_a_later_open" says "named pipe's end",
        "carrick-ladder an_input_comes_through_a_named_pipe" says "named pipe's end"] only_on "aarch64" only_waits 1;
    /// On a Mac, `select` uses the legacy 1,024-descriptor entry point instead of `select$DARWIN_EXTSN`.
    MacSelectStopsAt1024 => ["carrick reactor::tests::until_ready_works_past_1024_descriptors"
        says "past 1024"] only_on "aarch64";
    /// After one waiter of a named pipe reads EOF, sibling waiters that were already ready lose their end when `select` clears it.
    PipeEofForgottenForSiblings => [
        "carrick tap::tests::a_named_pipes_end_reaches_siblings_after_read_clears_readiness"
            says "sibling waiters of a named pipe missed its end"];
    /// The soft CPU takes a question, and never answers it. So whoever asked waits for good.
    ASoftCpuTakesAQuestion => ["carrick-ladder each_question_ends_once" says "how a question to a soft CPU ends"] only_on "aarch64-linux";

    // The end of a machine (#5573): what `src/model.rs` says of it, and what the library does.
    /// A stop asks the kernel, and waits for as long as the answer takes.
    AStopWaitsForTheKernel => [
        "carrick model::holds::a_kernel_that_never_asks" says "a thread sleeps for ever",
        "carrick jobs::tests::a_stop_ends_without_the_kernel" says "nobody told it"];
    /// Whoever stops the machine says how long it may take, and nobody listens.
    AStopHasNoLimit => ["carrick a_stop_ends_a_kernel_that_never_answers" says "it is still waiting for the kernel"] only_waits 0;
    /// It kicks the CPUs then, and waits for one that is in the host.
    AStopWaitsForEachCpu => ["carrick model::holds::a_cpu_that_the_host_keeps" says "a thread sleeps for ever"];
    /// The same in the library.
    GivingUpWaitsForEachCpu => ["carrick api::tests::a_stop_ends_without_a_cpu_that_the_host_keeps"
        says "it is still waiting for the kernel"] only_waits 0;
    /// The machine has stopped, and whoever stopped it waits for a thread that is in the embedder's clock.
    AStopWaitsForTheClock => ["carrick api::tests::a_stop_ends_without_a_clock_that_hangs"
        says "it is still waiting for the kernel"] only_waits 0;
    /// Two end the machine. The second one waits for as long as the first may.
    TheFirstOnesTimeIsForAll => ["carrick api::tests::each_has_its_own_time" says "the second one waits as long as the first"];
    /// It gives up on that thread, and whoever else waits for it still does.
    TheNextOneWaitsForTheClock => ["carrick jobs::tests::a_clock_that_hangs_holds_up_nobody" says "nobody told it"];
    /// It goes on without that CPU, and doesn't say which one it was.
    NobodyNamesTheCpu => [
        "carrick jobs::tests::the_end_without_a_cpu_never_changes" says "nobody says which CPU",
        "carrick api::tests::a_stop_ends_without_a_cpu_that_the_host_keeps" says "nobody says which CPU"];
    /// It goes on without that CPU, and nobody tells the others who wait for the machine.
    OnlyWhoeverStopsItHears => [
        "carrick model::holds::a_cpu_that_the_host_keeps" says "a thread sleeps for ever",
        "carrick jobs::tests::the_end_without_a_cpu_never_changes" says "nobody told it"];
    /// The kernel has halted just as the time is up, and whoever stops it hears that it was late.
    TheTimeCountsMoreThanTheAnswer => [
        "carrick model::holds::an_answer_as_the_time_is_up" says "two hear of different ends",
        "carrick jobs::tests::an_answer_counts_when_the_time_is_up" says "it is over, and the time counts more"];
    /// The CPU that was in the host leaves in the end, and the machine is over for another reason.
    TheLastCpuSaysItAgain => [
        "carrick model::holds::a_cpu_that_the_host_keeps" says "the end has changed",
        "carrick jobs::tests::the_end_without_a_cpu_never_changes" says "the end has changed"];
    /// That CPU still brings a request, and somebody takes it.
    ALateCpuIsHeard => [
        "carrick model::holds::a_cpu_that_the_host_keeps" says "a CPU is heard after the end",
        "carrick jobs::tests::the_end_without_a_cpu_never_changes" says "a CPU is heard after the end"];
    /// The kernel hears that it is to stop, and never of a kill that somebody waits for.
    AStopOvertakesTheKills => [
        "carrick model::holds::a_stop_that_is_answered" says "each program is killed before the stop",
        "carrick jobs::tests::a_kill_is_for_one_and_a_stop_for_each" says "each is killed before the stop"];
    /// The machine stops, and the kernel hasn't ended the programs yet. What they write to our own output is cut already, and they see it.
    TheCutOvertakesTheKills => ["carrick jobs::tests::nothing_is_cut_while_a_program_may_run" says "a program sees the cut"];
    /// Somebody has killed a program already, and the machine stops. The kernel hears of the same kill once more.
    AKillIsToldTwice => ["carrick jobs::tests::a_stop_beside_a_kill_kills_once" says "it hears of the same kill twice"];
    /// Whoever killed the program has gone, and it waits for its reader for ever.
    OnlyWhoeverKillsLetsGo => [
        "carrick model::holds::a_kill_that_takes_too_long" says "the program's end waits for whoever reads its pipe",
        "carrick jobs::tests::a_kill_that_is_late_is_done_all_the_same"
            says "the program's end waits for whoever reads its pipe"];
    /// One program isn't killed in time, and all others end with the machine.
    AKillGivesUpTheMachine => [
        "carrick model::holds::a_kill_that_takes_too_long" says "a kill that took too long has ended the machine",
        "carrick jobs::tests::a_kill_that_is_late_is_done_all_the_same"
            says "a kill that took too long has ended the machine"];
    /// The time is up, and a program hears that nobody knows what became of its change.
    TheTimeGivesUpAChange => ["carrick model::holds::a_change_on_its_way" says "the time gave up a change"];
    /// The host still makes a change, and whoever has stopped the machine takes it for done.
    NobodySaysWhatIsOnItsWay => ["carrick model::holds::a_change_on_its_way"
        says "nobody hears that a change is still on its way"];
}
