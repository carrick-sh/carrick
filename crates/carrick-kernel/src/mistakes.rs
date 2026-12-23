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
    LaunchLosesItsStack => ["carrick-ladder a_launch_without_memory"
        says "STACK: the threads don't have the stacks that are out"];
    /// A thread is made, and never comes into the run queue.
    NewThreadIsntQueued => ["carrick-ladder a_thread_is_whole_on_the_next_cpu"
        says "a thread could run, and nobody has queued it"];
    /// What a thread's role has dropped is still there when its process's role ends.
    ThreadsErrandsWait => ["carrick-ladder a_process_ends_in_order" says "left: 1324"];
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
        "carrick-ladder many_programs_that_never_run" says ", which nobody offers",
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
    /// The host may have stopped looking, and nobody tells it that there is more.
    NobodyRings => ["carrick-ladder the_first_line" says "it is still waiting for the kernel"];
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
        says "the program's output is wrong"];
    /// A program's file is never given back. The machine is a small one, so there is soon no memory left.
    APayloadIsKept => ["carrick-ladder nothing_is_left_after_two_thousand_programs" says "NoMemory"];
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
    NoTurnForWriters => ["carrick-ladder two_writers_keep_their_lines_whole"
        says "two writers got in each other's way"];
    /// A write faults halfway, and nobody hears what had gone before.
    PartialCopyLost => ["carrick-ladder a_write_that_faults_halfway"
        says "the program didn't hear that its bytes are gone"];
    /// The last program has let go of a stream, and it's closed at once, with bytes still queued.
    ClosesBeforeTheBytes => ["carrick-ladder the_last_end_closes_after_the_bytes"
        says "the stream closed without its last bytes"];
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
