//! What can go wrong in this crate, and who notices.
carrick_wire::mistakes! {
    /// A thread is ready and a CPU sleeps, and nobody tells it.
    QueueDoesntWake => ["carrick-ladder two_threads_pass_a_token"
        says "one waits, and no CPU takes the other"];
    /// All CPUs write into the first one's trace, over each other. The counts still add up.
    AllTraceIntoOneRing => ["carrick-ladder each_cpu_ran_a_thread"
        says ", and its trace has nothing of that"];
    /// Two CPUs write into each other's trace. Each is whole, and a crash report shows the wrong CPU's.
    TraceIntoTheNextRing => ["carrick-ladder each_cpu_ran_a_thread"
        says ", and its trace has nothing of that"];
    /// A CPU finds nothing to run and goes to sleep, though a thread has come meanwhile.
    SleepsBesideAThread => ["carrick-kernel sched::tests::no_cpu_sleeps_beside_a_thread"
        says "a CPU sleeps beside a thread"];
    /// A thread says that it sleeps while it still stands on its stack. Another CPU may run it then.
    ParksOnItsOwnStack => ["carrick-ladder two_threads_pass_a_token"
        says "a thread parks while it stands on its stack"];
    /// A thread that ends keeps its stack.
    StackNotGivenBack => [
        "carrick-ladder nothing_is_left_after_a_program"
            says "STACK: the threads don't have the stacks that are out",
        "carrick-ladder a_thread_is_whole_on_the_next_cpu"
            says "STACK: the threads don't have the stacks that are out"];
    /// An idle CPU sleeps, and doesn't know that somebody waits for a time.
    IdleForgetsTheAlarm => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu"
        says "every thread sleeps, and the row isn't over"];
    /// An idle CPU's alarm is set, and somebody there waits for an earlier time.
    KeepsTheLaterAlarm => ["carrick-ladder an_earlier_time_moves_the_alarm"
        says "TIME: a CPU goes to sleep, and its alarm comes too late"];
    /// The same, but the kernel thinks that it has moved the alarm. Only a clock shows that.
    AnEarlierAlarmIsOnlyNoted => ["carrick-ladder an_earlier_time_moves_the_alarm"
        says "an earlier time waited for the later alarm"];
    /// The clock has let an object go, and the CPU sleeps before it has told it.
    IdleSleepsOnErrands => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu"
        says "an object waits for nothing: it was granted, and it never ran"];
    /// An idle CPU keeps the last space that it had, and all its memory, though the process is long gone.
    IdleKeepsItsSpace => ["carrick-ladder an_idle_cpu_keeps_no_space" says "never came back"];
    /// There is no memory for a thread, and the stack that was for it is lost.
    LaunchLosesItsStack => [
        "carrick-ladder a_launch_without_memory"
            says "STACK: the threads don't have the stacks that are out",
        "carrick-ladder a_fork_without_memory_leaves_nothing" says "a spare stack is still there"];
    /// There is no thread for a new process after all, or it may not run. The stack that it had is lost.
    UnusedStackIsLost => ["carrick-ladder a_stop_before_a_child_has_a_thread"
        says "STACK: the threads don't have the stacks that are out"];
    /// A thread is made, and never comes into the run queue.
    NewThreadIsntQueued => ["carrick-ladder a_thread_is_whole_on_the_next_cpu"
        says "a thread could run, and nobody has queued it"];
    /// What a thread's role has dropped is still there when its process's role ends, and so is the program's memory.
    ThreadsErrandsWait => ["carrick-ladder a_process_ends_in_order" says "left: 13924"];
    /// A process is over, and its space isn't.
    ProcessKeepsItsSpace => ["carrick-ladder a_process_ends_in_order" says "left: 12394"];
    /// The CPU that a process has left still has its space.
    CpuKeepsADeadSpace => ["carrick-ladder a_process_ends_in_order" says "left: 12394"];
    /// Somebody sees that a process is closed, and its role hasn't ended.
    ClosedBeforeItsRoleEnds => ["carrick-ladder a_process_ends_in_order" says "it was closed after"];
    /// Somebody sees that a process is closed, and what its role has dropped is still there.
    ClosedBesideErrands => ["carrick-ladder a_process_ends_in_order" says "it was closed after"];
    /// A CPU takes a thread, and keeps the space of the one before it.
    SpaceNotSwitched => [
        "carrick-ladder two_programs_pass_a_token"
            says "a CPU runs a program, and has another space than the program's",
        "carrick-ladder the_toy_beside_hello"
            says "a CPU runs a program, and has another space than the program's",
        "carrick-ladder a_token_beside_hello"
            says "a CPU runs a program, and has another space than the program's"];
    /// A thread sleeps, and other programs use the vector registers and the thread pointer. It gets what they
    /// have left there.
    ExtraStaysBehind => ["carrick-ladder a_program_keeps_its_registers"
        says "left: End { how: Exited, code: 2 }"];
    /// A new program can read what the last one on its CPU has computed.
    NewProgramSeesOldVectors => ["carrick-ladder a_program_keeps_its_registers"
        says "left: End { how: Exited, code: 3 }"];
    /// Nobody hears of a program's fault, and it's back at the same instruction for ever.
    FaultEndsNobody => ["carrick-ladder a_fault_ends_only_its_program"
        says "a program computes that should have ended"];
    /// There is no memory for a program's page, and the program hears that it has made a mistake.
    NoMemoryIsAFault => ["carrick-ladder no_memory_for_a_page_ends_the_program"
        says "how: Faulted"];
    /// A thread waits for a time, and a program has taken its CPU. The alarm rings, and nobody looks why.
    ProgramHidesTheClock => [
        "carrick-ladder a_deadline_passes_while_a_program_runs"
            says "whoever is to end it still sleeps",
        "carrick-ladder a_call_sets_a_time"
            says "nobody has heard it: 1"];
    /// Somebody waits for an earlier time than the CPU's alarm, and the CPU goes back to its program.
    EarlierTimeForgotten => ["carrick-ladder a_call_sets_a_time" says "nobody has heard it: 1"];
    /// Somebody waits for a time on another CPU's clock. Nobody minds, because it isn't the first one there.
    LaterTimeOnAnyClock => ["carrick-ladder a_time_on_another_cpus_clock"
        says "failed: halt 0 (done="];
    /// A call has let an object go, and the program runs on before the object has heard it.
    CallsErrandsWait => ["carrick-ladder a_call_sets_a_time" says "nobody has heard it: 0"];
    /// The alarm has rung too early, and its CPU thinks that it is still set.
    RungAlarmStaysSet => ["carrick-ladder a_deadline_passes_while_a_program_runs"
        says "whoever is to end it still sleeps"];
    /// A process is killed, and its thread never hears of it.
    KillTellsNobody => ["carrick-ladder a_kill_ends_a_program"
        says "a process ends, and its thread hasn't heard of it"];
    /// A thread is told something while its program computes, and nobody interrupts its CPU.
    NudgeWakesNobody => ["carrick-ladder a_kill_ends_a_program"
        says "a program computes that should have ended"];
    /// A thread has slept and goes on at another CPU, and nobody hears of it. Its next alert goes to the old one.
    OnlyItsFirstCpuIsKnown => ["carrick-ladder a_kill_finds_a_program_at_its_new_cpu"
        says "a program computes that should have ended"];
    /// A thread looks whether it has been killed, and only then does what its call has left to do.
    LooksBeforeItDrains => ["carrick-ladder a_call_ends_its_own_program"
        says "a killed program goes on"];
    /// Whoever has just set a time for its CPU goes to sleep at once if a lock is taken.
    EarlierTimeEndsTheTries => ["carrick-ladder a_call_sets_a_time"
        says "whoever has set a time doesn't try for a lock"];
    /// Two want to end a process, and the second one says how it has ended.
    TheSecondEndWins => [
        "carrick-ladder the_first_to_end_a_process_wins"
            says "the first one to end it hasn't won",
        "carrick-ladder a_kill_meets_a_programs_own_end"
            says "the first one to end it hasn't won"];
    /// A thread sees to an alert, and is killed meanwhile. Then it goes back to its program.
    EntersWithoutLookingAgain => ["carrick-ladder an_alert_reaches_a_program"
        says "a killed program goes on"];
    /// The crash record doesn't say which thread ran.
    PanicHasNoThread => ["carrick-ladder a_panic_is_recorded" says "thread: 0, why: "];
    /// A load fails, and its process doesn't end.
    FailedLoadStaysOpen => [
        "carrick-ladder a_load_that_fails_ends_the_process"
            says "LEAVE: the last thread left a process that hadn't ended",
        "carrick-ladder a_kill_meets_a_programs_own_end"
            says "LEAVE: the last thread left a process that hadn't ended"];
    /// A CPU that wakes goes on, and doesn't ask whether another one is looking at everything.
    LeavesDuringTheCheck => [
        "carrick-ladder nobody_leaves_idle_during_the_check"
            says "a CPU goes on while another one looks at everything",
        "carrick-ladder a_late_nudge_waits_for_the_check"
            says "a CPU goes on while another one looks at everything",
        "carrick-ladder a_cpu_that_wakes_waits_for_the_one_that_looks"
            says "a CPU goes on while another one looks at everything"];
    /// A CPU that wakes sees to its alarm first, and only then asks whether another one is looking at everything.
    WorksBeforeItAsks => ["carrick-ladder a_cpu_that_wakes_waits_for_the_one_that_looks"
        says "a CPU goes on while another one looks at everything"];
    /// A CPU that wakes looks for a check before it has the lock, and not again once it has it. One may have begun
    /// in between.
    LooksOnlyWithoutTheLock => ["carrick-ladder a_cpu_wakes_just_as_the_last_one_goes_to_sleep"
        says "a CPU goes on while another one looks at everything"];
    /// An idle CPU sleeps, and doesn't know that the host owes it a reply. So the machine looks over.
    IdleForgetsTheHost => ["carrick-ladder the_first_line" says "SLOT: the machine is over"];
    /// A job doesn't wait until the host has its program's output. So the embedder hears that the program has
    /// ended, and may ask for its output too early.
    ReportBeforeTheBytes => ["carrick-ladder the_first_line" says "the program's output"];
    /// A job has reported that its program runs, and doesn't wait until it ends.
    JobForgetsItsNextStep => ["carrick-ladder the_first_line"
        says "a job went before the host knew how its program ended"];
    /// A stream sends the first bytes, and nobody waits for the next ones.
    StreamSendsOnce => ["carrick-ladder a_full_stream_makes_the_writer_wait"
        says "nobody sends what a stream may have"];
    /// A launch fails, and the host hears of that before it hears of the program's streams.
    FailsBeforeTheOpens => [
        "carrick-ladder a_launch_that_fails_beside_a_slow_host" says "is over, and an `Open` of it isn't answered"];
    /// Each way out of the kernel rings for the host, whether there is anything for it or not.
    RingsForNothing => [
        "carrick-ladder the_first_line" says "it rings when there is nothing",
        "carrick-ladder hello_makes_exactly_these_requests" says "it rings when there is nothing",
        "carrick-ladder a_write_to_an_idle_stream_is_one_trip" says "a write costs more than one request and one trip"];
    /// Each request rings for itself, though more of them come at once.
    EachRequestRings => [
        "carrick-ladder the_trips_of_one_line" says "trips to the host",
        "carrick-ladder hello_makes_exactly_these_requests" says "trips to the host"];
    /// The host hears that a program's outputs are closed, and in a second trip that it has ended.
    ItsOutputsRingAlone => ["carrick-ladder hello_makes_exactly_these_requests" says "trips to the host"];
    /// A thread on its way out leaves the bell to the next one, and that one doesn't know. So the host hears of a closed
    /// output whenever somebody rings for something else.
    NobodyRingsForWhoLeaves => [
        "carrick-guest-linux calls::a_closed_output_is_heard_beside_a_busy_program" says "nobody rings",
        "carrick-guest-linux calls::a_closed_output_is_heard_before_the_cpu_sleeps" says "nobody rings"];
    /// The host may have stopped looking, and nobody tells it that there is more.
    NobodyRings => ["carrick-ladder the_first_line" says "the kernel wasn't up in"];
    /// A CPU takes the replies, and only then clears the note that brought it there.
    LooksThenClears => ["carrick-ladder many_programs_side_by_side" says "it is still waiting for the kernel"];
    /// The last program has let go of a stream, and nobody tells the host.
    CloseForgotten => ["carrick-ladder the_first_line" says "SLOT: the machine is over"];
    /// A stream's last slot is the next one's first.
    StreamsShareASlot => ["carrick-kernel host::tests::every_stream_has_slots_of_its_own"
        says "has two owners, and one is 1"];
    /// `Open` or `Close` has been answered, and its slot isn't back.
    ControlSlotLost => ["carrick-ladder the_first_line"
        says "SLOT: a stream went while a request was out for it"];
    /// What goes to the host always begins where the buffer does, however much has gone already.
    SendsFromTheStart => ["carrick-ladder a_full_stream_makes_the_writer_wait"
        says "no more than the ring holds: BadSlot"];
    /// A stream got fewer frames than it had asked for, and doesn't look how many. It writes behind them.
    ARingLongerThanItsBuffer => ["carrick-ladder a_stream_in_memory_that_is_all_in_pieces"
        says "more than its buffer"];
    /// It looks only whether it got a single one. If it got some, it takes them for all.
    OnlyOnePageIsShort => ["carrick-ladder a_stream_as_long_as_the_longest_run"
        says "more than its buffer"];
    /// A program's file is never given back. The machine is a small one, so there is soon no memory left.
    APayloadIsKept => ["carrick-ladder nothing_is_left_after_two_thousand_programs" says "NoMemory"];
    /// The host has a request, and doesn't hear that more has come since.
    WritesInSilence => ["carrick-ladder what_comes_meanwhile_needs_no_request"
        says "it doesn't find the second line"];
    /// A writer says how much there is once it has let go of the lock. Another one may have come and gone meanwhile, and
    /// has said more.
    CountsOutsideTheLock => ["carrick-ladder the_count_never_goes_back"
        says "somebody has put a lower number there"];
    /// The host takes no more, and the program never hears of it.
    HostErrorForgotten => ["carrick-ladder a_closed_host_end_is_an_error_and_no_hang"
        says "it is still waiting for the kernel"];
    /// A job doesn't look whether the host has the bytes.
    TakenDoesntCount => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// The host takes a part, and all that it was asked to take counts as gone.
    TakenNotCounted => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// A job waits for the first of its streams, and not for the others.
    EmptyOneOnly => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// The same, but for its standard error only.
    StderrIsForgotten => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// A job is reported while the host still has to take the very last byte.
    OneByteLess => ["carrick-ladder the_exit_report_follows_the_output"
        says "the program is over, and its output isn't here"];
    /// A job that has written nothing is reported before the host has opened its streams.
    ReportBeforeTheOpen => ["carrick-ladder a_report_waits_for_the_open"
        says "is over, and an `Open` of it isn't answered"];
    /// The host takes none of the bytes and says that it's closed, and the kernel takes that for nonsense.
    ClosedTakesSomething => ["carrick-ladder a_host_that_takes_nothing"
        says "SLOT: the host took no bytes, and doesn't say why"];
    /// The host claims to have moved bytes for a request that has none.
    BytesForNothingPass => [
        "carrick-ladder an_open_that_moves_bytes_stops_the_kernel" says "passes, and should stop",
        "carrick-ladder a_report_that_moves_bytes_stops_the_kernel" says "passes, and should stop"];
    /// The host never opened a stream, and is asked to close it.
    CloseUnknown => ["carrick-ladder an_open_that_the_host_refuses" says "the host knows no such stream"];
    /// The host closes its end while somebody copies, and those bytes stay queued.
    WroteAfterBroken => ["carrick-ladder a_host_that_closes_beside_a_writer"
        says "the host takes no more, and gets more"];
    /// An error for a report or a `Close` is thrown away.
    RefusedReportPasses => [
        "carrick-ladder a_report_that_is_refused_stops_the_kernel" says "passes, and should stop",
        "carrick-ladder a_close_that_is_refused_stops_the_kernel" says "passes, and should stop"];
    /// Two writers copy into the same room.
    NoTurnForWriters => ["carrick-ladder the_count_never_goes_back" says "the lines are wrong"];
    /// A writer goes on as soon as one byte is free, and the rest of its line comes later.
    AByteIsRoomEnough => ["carrick-ladder a_line_waits_until_all_of_it_fits" says "a line is torn"];
    /// It writes only up to the end of the ring, and gives its turn back there.
    StopsAtTheEndOfTheRing => ["carrick-ladder a_line_waits_until_all_of_it_fits" says "a line is torn"];
    /// Whoever wants less room goes past a writer that waits for more.
    NobodyWaitsBehindTheFirst => ["carrick-ladder a_page_beside_a_flood_of_lines"
        says "the page doesn't come right after the child's turn"];
    /// A write that mustn't wait hears that there is no room, only because somebody else is just copying.
    AnotherWriterLooksFull => ["carrick-ladder a_write_that_mustnt_wait_beside_a_copy" says "its line is lost"];
    /// It waits as long as another writer does, and that one waits for the host.
    WaitsForWhoeverWaits => ["carrick-ladder a_write_that_mustnt_wait_beside_one_that_waits"
        says "one CPU should be at"];
    /// It is killed while it waits for room, and nobody else ever writes.
    KilledWriterKeepsItsTurn => ["carrick-ladder a_turn_that_ends_without_room"
        says "the child never got its turn"];
    /// The host closes its end, whoever waited for room hears of that, and nobody behind it does.
    BrokenKeepsTheTurn => ["carrick-ladder a_turn_that_ends_without_room"
        says "one of the two still waits"];
    /// A short write runs into a hole, and the bytes before it go.
    HalfALineGoes => ["carrick-ladder a_line_that_faults_halfway" says "half a line has gone",
        "carrick-ladder a_write_stops_at_a_hole" says "carrick's answers to"];
    /// `poll` calls a stream writable as long as one more byte goes in. A pipe of Linux needs room for 4096.
    AByteLooksLikeRoom => ["carrick-ladder a_look_at_a_stream"
        says "a look with 4095 bytes free"];
    /// The host has refused a stream, and `poll` doesn't say so.
    LooksUnbroken => ["carrick-ladder a_look_at_a_broken_stream" says "a look at it"];
    /// The host takes no more, and a write that mustn't wait hears that there is no room yet. So it tries for ever.
    BrokenLooksFull => ["carrick-guest-linux calls::a_full_output_that_nobody_reads" says "nobody reads"];
    /// A long write faults halfway, and nobody hears what had gone before.
    PartialCopyLost => ["carrick-ladder a_write_that_faults_halfway"
        says "the program didn't hear that its bytes are gone"];
    /// The last program has let go of a stream, and it's closed at once, with bytes still queued.
    ClosesBeforeTheBytes => ["carrick-ladder the_last_end_closes_after_the_bytes"
        says "the stream closed without its last bytes"];
    /// The control thread asks for the next command only once a program has loaded, so a stuck one can't be killed.
    /// Nobody waits for the host then, and that looks like the end of the machine.
    AsksOnlyAfter => ["carrick-ladder a_stuck_load_can_be_killed"
        says "LEAVE: the machine is over, and a program isn't"];
    /// The control thread asks for the next command, and carries out a kill only when that one comes. So the host
    /// takes no more of the program's output, and the program ends because of that.
    AsksBeforeTheKill => ["carrick-ladder a_kill_is_done_once_the_kernel_asks_again"
        says "the kernel wants the next command, and hasn't killed it yet"];
    /// A program is killed while it loads, and the host hears what the personality has made of that.
    LoadHidesTheKill => ["carrick-ladder a_stuck_load_can_be_killed" says "NotStarted(BadProgram)"];
    /// There is no memory for a stream, and its number is lost.
    IdLeaksOnFailure => ["carrick-ladder no_memory_for_a_launch_is_reported"
        says "SLOT: the machine is over, and not every slot is back"];
    /// A program is killed while it copies, and leaves without a word. Nobody else can write to that stream.
    KilledWriterKeepsTheRoom => ["carrick-ladder a_killed_writer_leaves_its_room"
        says "the child never got its turn"];
    /// A thread waits for a CPU, and the program that an interrupt has stopped goes on.
    ProgramKeepsItsCpu => [
        "carrick-ladder a_command_gets_a_cpu"
            says "the kernel sleeps, and wants no command",
        "carrick-ladder who_gives_way_goes_last"
            says "they ran in this order"];
    /// A long loop in the kernel never lets anybody else have its CPU.
    LongLoopKeepsItsCpu => ["carrick-ladder a_long_loop_breathes"
        says "nobody else has had this CPU"];
    /// What it drops stays on this CPU's list until it's over.
    LongLoopKeepsErrands => ["carrick-ladder a_long_loop_breathes"
        says "what the loop has dropped is still there"];
    /// It goes on although its program has been killed.
    LongLoopIsDeaf => ["carrick-ladder a_long_loop_breathes"
        says "the loop of a killed program goes on"];
    /// The vector registers and the thread pointer of a copy are those that the last program here has left.
    ChildSeesOldVectors => ["carrick-ladder a_copy_goes_on_where_it_was"
        says "how the copy left"];
    /// Its parent has been killed, and the child is there nevertheless.
    CommitsBesideAKill => ["carrick-ladder a_parent_killed_before_the_commit_has_no_child"
        says "it has a child"];
    /// A child begins with its program, and only then looks whether it has been killed.
    ChildSkipsTheLook => ["carrick-ladder a_child_killed_before_its_first_step"
        says "a killed child runs its program"];
    /// Two end a container at once, and each gives its own reason to those that it comes to first.
    EachEndHasItsReason => ["carrick-ladder a_container_ends_for_one_reason"
        says "why everybody has ended"];
    /// A container is being ended, and hasn't come to a process yet that forks.
    JoinsWhileEnding => ["carrick-ladder a_container_ends_as_a_process_forks"
        says "a process joins a container that has ended"];
    /// The first process of a container goes, and nobody ends the others.
    ContainerOutlivesItsFirst => ["carrick-ladder a_container_ends_with_its_first_process"
        says "every thread sleeps, and the row isn't over"];
    /// The first process has gone, and nobody waits for the others.
    EmptyWithTheFirst => ["carrick-ladder a_container_ends_with_its_first_process"
        says "how many children had left by then"];
    /// The host hears that a job is over as soon as its first process has gone.
    JobWaitsForTheFirst => ["carrick-ladder the_job_ends_with_its_last_process"
        says "a child still runs, and the job is over"];
    /// Only the first few processes of a container hear that it ends.
    EndsOnePortion => ["carrick-ladder a_container_ends_as_a_process_forks"
        says "a container has ended, and a process in it hasn't heard of it"];
    /// The idle check takes a child for lost that its parent hasn't committed yet.
    UncommittedIsLost => ["carrick-ladder an_abandoned_child_leaves_nothing"
        says "a thread could run, and nobody has queued it"];
    /// A personality changes its program's thread pointer, and the CPU never hears of it.
    ExtraIsOnlyLookedAt => ["carrick-ladder a_personality_changes_a_thread_pointer"
        says "how the program with another thread pointer left"];
    /// An interrupt comes for a CPU, and a thread that didn't sleep after all goes on there. Nobody remembers the
    /// interrupt.
    WhoGoesOnForgetsTheOthers => ["carrick-ladder a_command_comes_as_a_wait_ends"
        says "a command waits for a program whose wait is over"];
    /// The CPU has taken an answer of the host by itself, and waits for an interrupt that never comes.
    OnlyInterruptsCount => ["carrick-ladder an_answer_without_an_interrupt"
        says "its answer is here, and no interrupt comes"];
    /// A sleeper's time has come, and its alarm hasn't rung yet when the CPU looks. Nobody remembers that it was woken.
    LateAlarmsDontCount => ["carrick-ladder a_time_comes_before_its_alarm"
        says "it still sleeps, beside a program that computes"];
    /// A program gives way between any two steps, and nobody keeps its registers.
    GivesWayWithoutItsRegisters => ["carrick-ladder a_program_that_gives_way_keeps_its_registers"
        says "it has lost its number"];
    /// A command comes in the middle of a call. The kernel sees it on the way out, and the program goes on.
    CallsTakeTheInterrupt => ["carrick-ladder a_command_comes_in_the_middle_of_a_call"
        says "a command waits for a program that has called"];
    /// Nobody waits for the CPU, and each interrupt costs a trip to the scheduler and back all the same.
    GivesWayToNobody => ["carrick-ladder an_interrupt_for_nobody_is_no_switch" says "it gives way to nobody"];
    /// An interrupt was only for the CPU itself, as for a flush. The program leaves the CPU all the same.
    GivesWayForNothing => ["carrick-ladder a_switch_for_three_passes" says "switches for 2 * 9,999 passes"];
    /// The control thread goes behind all the programs that are ready.
    CommandsWaitTheirTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "the kernel sleeps, and wants no command"];
    /// A program is killed while it waits for a CPU, and it leaves when all before it have had theirs.
    KilledWaitsItsTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "a command waits for programs that compute"];
    /// The same, for a program that slept when it was killed.
    KilledSleeperWaitsItsTurn => ["carrick-ladder a_command_gets_a_cpu"
        says "a command waits for programs that compute"];
    /// A program kills one that sleeps, and goes on. Nobody looks for the other one until something interrupts the CPU.
    KillerForgetsWhoSlept => ["carrick-ladder a_program_kills_another_one"
        says "waits for the one that has killed it: it slept"];
    /// The same, for one that waits for the CPU.
    KillerForgetsWhoWaits => [
        "carrick-ladder a_program_kills_another_one"
            says "waits for the one that has killed it: it is new",
        "carrick-ladder a_kill_while_every_cpu_computes"
            says "a killed program waits for programs that compute"];
    /// A program's call wakes a thread of the kernel's own, and the program goes on. Nobody looks for that thread until
    /// something interrupts the CPU.
    CallerForgetsTheKernel => ["carrick-ladder a_call_wakes_the_kernels_own_thread"
        says "the kernel's own thread waits for a program"];
    /// A program wakes a thread that goes first. It leaves its CPU for that one, though another CPU has been woken and
    /// is on its way.
    EachWakerGivesWay => [
        "carrick-ladder a_killer_keeps_its_cpu" says "only the child needs a CPU",
        "carrick-kernel sched::tests::a_kill_needs_no_cpu_while_another_one_comes"
            says "two CPUs come"];
    /// Two CPUs have been woken. One has a thread now, and nobody counts on the other one any more.
    OneArrivalIsAll => ["carrick-kernel sched::tests::a_kill_needs_no_cpu_while_another_one_comes"
        says "one CPU still comes"];
    /// A CPU has been woken and has a thread now. The others still count on it.
    StaysOnItsWay => [
        "carrick-ladder a_program_kills_another_one"
            says "waits for the one that has killed it: it slept",
        "carrick-ladder a_kill_while_every_cpu_computes"
            says "a killed program waits for programs that compute"];
    /// A kill comes for a job that is over, and the kernel stops.
    FinishedJobIsAMistake => ["carrick-ladder a_kill_for_a_finished_job_is_no_mistake"
        says "a kill for a job that isn't there"];
    /// The host has written less than its command says, and the rest is from an earlier one.
    AnotherLengthPasses => ["carrick-ladder a_command_of_another_length_stops_the_kernel"
        says "passes, and should stop"];
    /// A command names something that its verb has no use for, and the kernel doesn't look at it.
    SaysTooMuchAndPasses => ["carrick-ladder a_command_that_says_too_much_stops_the_kernel"
        says "passes, and should stop"];
    /// A job has news while another one's are on their way, and nobody hears of it.
    SecondReportIsLost => ["carrick-ladder two_programs_that_end_at_once_are_both_reported"
        says "a job went before the host knew how its program ended"];
    /// Standard output and error are the same, and the host is asked to open them twice.
    SameOfferOpensTwice => ["carrick-ladder the_same_offer_twice_is_one_stream" says "which nobody offers"];
    /// A job waits until nobody can write to its streams any more, and not only its own program.
    WaitsForTheLastEnd => ["carrick-ladder a_child_that_keeps_stdout_doesnt_hold_the_report"
        says "its child is still there"];
    /// A launch fails, and the control thread waits until the host has opened its streams.
    WaitsForTheOpens => ["carrick-ladder a_failed_launch_holds_up_nobody" says "the first launch is stuck"];
    /// `Stop` ends the first program, and forgets the others.
    StopEndsOneProgram => ["carrick-ladder stop_ends_everything_and_halts"
        says "LEAVE: the machine is over, and a program isn't"];
    /// `Stop` has ended every program, and a new one still starts.
    StartsBesideTheStop => ["carrick-ladder a_stop_beside_a_launch"
        says "LEAVE: the machine is over, and a program isn't"];
    /// `Stop` ends every program first, and one that comes just after that still starts.
    ClosesAfterTheWalk => ["carrick-ladder a_child_comes_while_programs_are_ended"
        says "LEAVE: the machine is over, and a program isn't"];
    /// A container is ended before anybody is in it, and then its first process comes and never hears of it.
    StartsInWhatHasEnded => ["carrick-ladder a_stop_before_a_child_has_a_thread"
        says "a process joins a container that has ended"];
    /// Whoever asks for random bytes leaves the key as it was, so the next one gets the same bytes.
    EverybodyGetsTheSame => ["carrick-ladder on_carrick::every_program_gets_random_bytes_of_its_own"
        says "two are the same"];
    /// Every 64 random bytes of one request are the same.
    EveryBlockIsTheFirst => ["carrick-kernel random::tests::a_long_request_gets_one_block_after_the_other"
        says "of 65 bytes"];
    /// A CPU doesn't look whether there is memory where the kernel wants to begin. The loader sees to that too, so only
    /// a boot record that somebody has changed shows it.
    NobodyLooksForRoom => ["carrick-ladder a_kernel_without_room" says "too little memory, and"];
}
