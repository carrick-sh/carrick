//! What can go wrong in `sched.rs`, and who notices.
carrick_wire::mistakes! {
    /// A thread is ready and a CPU sleeps, and nobody tells it.
    QueueDoesntWake => ["carrick-ladder two_threads_pass_a_token"
        says "one waits, and no CPU takes the other"] only_waits 1;
    /// A thread of the kernel's own needs no user addresses. So its CPU gives back the space that it has, and goes on
    /// using it.
    TheKernelsOwnThreadGivesItBack => ["carrick-ladder an_old_space_goes_beside_a_busy_cpu"
        says "a space goes while CPU"];
    /// The same, but its CPU keeps the space for as long as that thread runs. The program is long gone, and its memory isn't back.
    TheKernelsOwnThreadKeepsASpace => [
        "carrick-ladder an_old_space_goes_beside_a_busy_cpu" says "the old space stays, and only a CPU has it",
        "carrick-ladder an_old_space_goes_from_every_cpu" says "the old space stays, and only a CPU has it"];
    /// A CPU is told twice of each thread that is ready. It comes at the first one, so only the count shows that.
    EachWakeTwice => ["carrick-ladder a_sleeping_cpu_is_woken_once"
        says "2 wakes for one thread, and its CPU was asleep"];
    /// A thread is ready and no CPU sleeps. One is told all the same, though each looks for itself before it sleeps.
    WakesABusyCpu => ["carrick-ladder a_sleeping_cpu_is_woken_once"
        says "1 wakes for one thread, and no CPU slept"];
    /// The same, but only if none of the others is about to look: each has a thread already.
    WakesACpuThatRuns => ["carrick-ladder a_sleeping_cpu_is_woken_once"
        says "1 wakes for one thread, and no CPU slept"];
    /// A CPU's own alarm ends its sleep, and nobody hears of that. So whoever makes a thread ready tells it once more.
    AnAwakeCpuCountsAsAsleep => ["carrick-ladder a_sleeping_cpu_is_woken_once"
        says "1 wakes for one thread, and its CPU's alarm had woken that"];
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
            says "STACK: the threads don't have the stacks that are out",
        "carrick-ladder threads_leave_nothing::two_thousand_return"
            says "STACK: the threads don't have the stacks that are out"];
    /// An idle CPU sleeps, and doesn't know that somebody waits for a time.
    IdleForgetsTheAlarm => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu"
        says "every thread sleeps, and the row isn't over"];
    /// All CPUs sleep, and one of them has set its alarm. Another one has taken back since then what waited for that. The machine is
    /// over only when that alarm rings.
    AnOldAlarmCounts => [
        "carrick-ladder a_time_that_is_taken_back_keeps_nobody"
            says "the machine was over, and stayed until a time that nobody waits for",
        "carrick-ladder a_machine_stops_before_an_old_alarm" says "how the CPUs halted"];
    /// Somebody wants memory, asks a CPU for its pocket, and sleeps. That one sleeps too, or is about to, and the last of them says that the
    /// machine is over.
    TheLastOneForgetsTheQuestion => [
        "carrick-kernel sched::tests::it_isnt_over_while_a_question_is_out" says "0 will answer",
        "carrick-kernel model::pockets::many::all_sleep_and_a_question_is_out"
            says "the machine is over, and a CPU has the memory that a program waits for",
        "carrick-kernel model::pockets::ships::all_sleep_and_a_question_is_out"
            says "the machine is over, and a CPU has the memory that a program waits for"];
    /// The last CPU goes to sleep, and looks only at its own clock. Somebody still waits for a time on another one, and the
    /// machine seems over.
    OnlyItsOwnClockCounts => [
        "carrick-kernel sched::tests::an_alarm_counts_while_somebody_waits_for_it"
            says "CPU 0 has set its alarm, and Some(CpuId(0)) has a waiter",
        "carrick-ladder a_cpu_wakes_just_as_the_last_one_goes_to_sleep"
            says "every thread sleeps, and the test isn't over"];
    /// A CPU has nobody to run and sleeps, though more are due at its clock than one hold has let go.
    ACpuSleepsWithARest => [
        "carrick-kernel model::rests::many::a_cpu_with_nobody_to_run_goes_on"
            says "this CPU sleeps, and one is due",
        "carrick-kernel model::rests::ships::a_cpu_with_nobody_to_run_goes_on"
            says "this CPU sleeps, and one is due"];
    /// A program has the CPU, and nobody sets the alarm for those who are due and still wait.
    ARestSetsNoAlarm => [
        "carrick-kernel model::rests::many::a_program_runs_between_two_portions"
            says "when the CPU goes on with the rest",
        "carrick-kernel model::rests::ships::a_program_runs_between_two_portions"
            says "when the CPU goes on with the rest"];
    /// The last of a rest has gone, and nobody sets the alarm for those whose time is still to come.
    ARestForgetsTheNextTime => [
        "carrick-kernel model::rests::many::one_with_a_later_time_waits_behind_a_rest"
            says "who waits behind a rest is forgotten",
        "carrick-kernel model::rests::ships::one_with_a_later_time_waits_behind_a_rest"
            says "who waits behind a rest is forgotten"];
    /// One portion comes after the other, and no program has the CPU in between.
    ARestHasNoPause => [
        "carrick-kernel model::rests::many::a_program_runs_between_two_portions"
            says "the program has time for itself",
        "carrick-kernel model::rests::ships::a_program_runs_between_two_portions"
            says "the program has time for itself"];
    /// An idle CPU's alarm is set, and somebody there waits for an earlier time.
    KeepsTheLaterAlarm => ["carrick-ladder an_earlier_time_moves_the_alarm"
        says "TIME: a CPU goes to sleep, and its alarm comes too late"];
    /// The same, but the kernel thinks that it has moved the alarm. Only a clock shows that.
    AnEarlierAlarmIsOnlyNoted => ["carrick-ladder an_earlier_time_moves_the_alarm"
        says "an earlier time waited for the later alarm"];
    /// The clock has let an object go, and the CPU sleeps before it has told it. Its list isn't empty then, and the check before the sleep sees that.
    IdleSleepsOnErrands => ["carrick-ladder a_wait_ends_in_time_on_an_idle_cpu"
        says "a CPU goes on, and memory is still on its way there"];
    /// An idle CPU keeps the last space that it had, and all its memory, though the process is long gone.
    IdleKeepsItsSpace => ["carrick-ladder an_idle_cpu_keeps_no_space" says "an idle CPU keeps a program's space"];
    /// A CPU takes a thread, and keeps the space of the one before it.
    SpaceNotSwitched => [
        "carrick-ladder two_programs_pass_a_token"
            says "a CPU runs a program, and has another space than the program's",
        "carrick-ladder the_toy_beside_hello"
            says "a CPU runs a program, and has another space than the program's",
        "carrick-ladder a_token_beside_hello"
            says "a CPU runs a program, and has another space than the program's"];
    /// A thread sleeps, and other programs use the vector registers and the thread pointer. It gets what they
    /// have left there. If it gave way before its program's first instruction, the program sees it at its start, and
    /// otherwise later. So the test has two codes for it, and says this for both (#4905).
    ExtraStaysBehind => ["carrick-ladder a_program_keeps_its_registers"
        says "a program has another's registers: End { how: Exited, code: "];
    /// Whoever leaves has used far more of its stack than it should, and nothing stops yet.
    ALeavingThreadGoesDeeper => ["carrick-ladder every_wait_may_take_a_while"
        says "bytes of its stack, and nobody should use more than 10240"];
    /// Somebody waits for an earlier time than the CPU's alarm, and the CPU goes back to its program.
    EarlierTimeForgotten => ["carrick-ladder a_call_sets_a_time" says "nobody has heard it: 1"];
    /// Somebody waits for a time on another CPU's clock. Nobody minds, because it isn't the first one there.
    LaterTimeOnAnyClock => ["carrick-ladder a_time_on_another_cpus_clock"
        says "failed: halt 0 (done="];
    /// The alarm has rung too early, and its CPU thinks that it is still set.
    RungAlarmStaysSet => ["carrick-ladder a_deadline_passes_while_a_program_runs"
        says "whoever is to end it still sleeps"] only_waits 1;
    /// The same with an alarm that was left over, and only a sleeper waits for the next one.
    AnOldAlarmStaysSet => ["carrick-ladder threads::an_old_alarm_before_a_sleepers_time"
        says "whether it's over after 10 ms"];
    /// A thread is told something while its program computes, and nobody interrupts its CPU.
    NudgeWakesNobody => ["carrick-ladder a_kill_ends_a_program"
        says "the kill did not ring the computing CPU"];
    /// A thread has slept and goes on at another CPU, and nobody hears of it. Its next alert goes to the old one.
    OnlyItsFirstCpuIsKnown => ["carrick-ladder a_kill_finds_a_program_at_its_new_cpu"
        says "the kill did not ring the program's new CPU"];
    /// Whoever has just set a time for its CPU goes to sleep at once if a lock is taken.
    EarlierTimeEndsTheTries => ["carrick-ladder a_call_sets_a_time"
        says "whoever has set a time doesn't try for a lock"];
    /// The crash record doesn't say which thread ran.
    PanicHasNoThread => ["carrick-ladder a_panic_is_recorded" says "thread: 0, why: "];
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
    /// A CPU takes the replies, and only then clears the note that brought it there.
    LooksThenClears => ["carrick-ladder an_answer_as_its_cpu_rings_is_heard" says "nobody has heard the answer"];
    /// A CPU looks whether somebody wants its pocket, and only then clears the note that brought it there.
    AnswersThenClears => [
        "carrick-kernel model::memory::many::a_pocket_holder_that_is_idle" says "a thread sleeps for ever",
        "carrick-kernel model::memory::ships::a_pocket_holder_that_is_idle" says "a thread sleeps for ever"];
    /// A thread waits for a CPU, and the program that an interrupt has stopped goes on.
    ProgramKeepsItsCpu => [
        "carrick-ladder a_command_gets_a_cpu"
            says "the kernel sleeps, and wants no command",
        "carrick-ladder who_gives_way_goes_last"
            says "they ran in this order"];
    /// An interrupt comes for a CPU, and a thread that didn't sleep after all goes on there. Nobody remembers the
    /// interrupt.
    WhoGoesOnForgetsTheOthers => ["carrick-ladder a_command_comes_as_a_wait_ends"
        says "a command waits for a program whose wait is over"];
    /// A sleeper's time has come, and its alarm hasn't rung yet when the CPU looks. Nobody remembers that it was woken.
    LateAlarmsDontCount => [
        "carrick-ladder a_time_comes_before_its_alarm" says "it still sleeps, beside a program that computes",
        "carrick-ladder debts::the_clocks_wake_isnt_the_programs" says "wakes by one that has shown it"];
    /// A test wants no slice to end, and an interrupt of the host still takes the CPU from a thread if another one is ready. So the threads
    /// have another order now and then, and a run misses its place.
    AnInterruptTakesTheCpu => ["carrick-ladder an_interrupt_takes_no_cpu_if_no_slice_ends"
        says "no slice ends: CPUs that an interrupt has taken away"];
    /// A program gives way between any two steps, and nobody keeps its registers.
    GivesWayWithoutItsRegisters => ["carrick-ladder a_program_that_gives_way_keeps_its_registers"
        says "it has lost its number"];
    /// Nobody waits for the CPU, and each interrupt costs a trip to the scheduler and back all the same.
    GivesWayToNobody => [
        "carrick-ladder an_interrupt_for_nobody_is_no_switch" says "it gives way to nobody",
        "carrick-ladder debts::a_slice_ends_in_the_middle_of_a_debt"
            says "a CPU has another thread: only the woken one's"];
    /// A program is killed while it waits for a CPU, and it leaves when all before it have had theirs.
    KilledWaitsItsTurn => ["carrick-ladder a_command_gets_a_cpu"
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
    /// Somebody asks what is out, and nobody looks whether another CPU is in the middle of something.
    CountsBesideAnother => ["carrick-kernel sched::tests::a_cpu_is_alone_once_all_others_sleep"
        says "CPU 1 is awake"];
    /// The same, for a thread that waits for a CPU, and may be in the middle of something too.
    CountsBeforeAnother => ["carrick-kernel sched::tests::a_cpu_is_alone_once_all_others_sleep"
        says "a thread waits for the only CPU"];
    /// A CPU has been woken and has a thread now. The others still count on it.
    StaysOnItsWay => [
        "carrick-ladder a_program_kills_another_one"
            says "waits for the one that has killed it: it slept",
        "carrick-ladder a_kill_while_every_cpu_computes"
            says "a killed program waits for programs that compute"];
    /// Whoever has let go of the kernel's lock still seems to have it. So a call that sleeps meets the next one, which only comes
    /// after it.
    TheLastOneStillHasTheLock => ["carrick-ladder whoever_has_let_go_of_the_lock_hasnt_got_it"
        says "it has noted somebody who has let go"];
    /// Whoever takes an object's lock doesn't ask whether another CPU looks at everything just then. So it may change the object meanwhile.
    AnObjectsLockSkipsTheChecker => ["carrick-ladder whoever_takes_an_objects_lock_asks_for_a_check"
        says "a CPU has left, and another one looks at everything, and changes an object"];
    /// However many wait at a gate, looking at them doesn't count towards the limit of a hold.
    ALookIsNoStep => ["carrick-ladder a_look_counts_as_steps" says "nobody has counted them"];
    /// Nobody hears of it if a CPU does too much while it has an object's lock.
    AnObjectsHoldCountsNoSteps => ["carrick-ladder an_objects_hold_counts_its_steps"
        says "nobody has counted them"];
    /// A CPU doesn't know that it has an object's lock. So nobody hears of it if a page loses its last count meanwhile.
    NobodyKnowsOfAnObjectsLock => ["carrick-ladder no_page_ends_while_an_object_is_locked"
        says "the page went, and nobody has said a word"];
    /// A CPU that has the kernel's lock is through with an object, and its steps begin at 0 again.
    AHoldForgetsTheOuterSteps => ["carrick-ladder a_hold_counts_what_is_done_with_an_object"
        says "nobody has counted them"];
    /// There is one note of who has the kernel's lock. Whoever takes an object's writes there too, and then nobody seems to have either.
    AnObjectsHoldClearsTheNote => ["carrick-ladder an_objects_lock_isnt_the_kernels"
        says "how often it has noted who has the lock"];
    /// Somebody asks whether another CPU waits for an object, and hears about the kernel's lock.
    AnObjectAsksAboutTheKernelsLock => ["carrick-ladder an_objects_lock_isnt_the_kernels"
        says "a CPU waits for another lock, and not here"];
    /// Whoever computes loses its CPU at once if somebody else wants it.
    ///
    /// No other test may count on a whole slice. So with this planted all others still pass: `scripts/short-slices.sh`.
    ASliceIsNothing => ["carrick-ladder a_slice_ends_each_three_ms_and_never_alone"
        says "no slice alarm before 3 ms"];
    /// A thread that computes never has its slice ended.
    ASliceNeverEnds => [
        "carrick-kernel model::turns::two_bound_threads_share_their_cpu" says "sleeps for ever",
        "carrick-ladder a_slice_ends_each_three_ms_and_never_alone" says "one slice alarm at 3 ms"];
    /// A CPU wakes, and none of its notes says what for.
    ASleepEndsWithoutItsCause => ["carrick-ladder a_note_says_what_ended_a_sleep" says "nobody says that its alarm ended the sleep",
        "carrick-ladder a_sleeping_cpu_is_woken_once" says "nobody says that its alarm had woken it"];
    /// What ended a sleep stands in each later note too, as if the CPU had slept again.
    ACauseIsSaidTwice => ["carrick-ladder a_cause_is_said_once" says "it hasn't slept since"];
    /// A thread alone on its CPU sets an alarm for a slice anyway.
    AnAlarmForNobody => ["carrick-kernel sched::tests::alone_means_no_alarm"
        says "alone on CPU must set no alarm",
        "carrick-ladder what_nobody_waits_for_costs_exactly_this" says "Alarm: "];
    /// Each queued thread interrupts a busy CPU instead of waiting for slices.
    EachArrivalInterrupts => ["carrick-kernel sched::tests::one_interrupt_for_each_slice"
        says "no interrupt"];
    /// At the end of a slice, no other busy CPU without a slice is interrupted.
    OnlyOneCpuTakesTurns => ["carrick-kernel sched::tests::one_interrupt_for_each_slice"
        says "other busy CPU"];
    /// A CPU takes a thread that may not run on it.
    TakesWhomItMayNot => ["carrick-kernel model::turns::a_thread_is_moved_wherever_it_is"
        says "a CPU takes a thread that may not run there"];
    /// The only CPU that may run a thread stays asleep when it is queued.
    ALonelyCpuSleepsOn => ["carrick-kernel sched::tests::the_only_allowed_cpu_sleeps"
        says "a thread waits while all CPUs sleep"];
    /// A slice end hides an earlier timer on the same CPU.
    ASliceForgetsTheTimers => ["carrick-kernel sched::tests::a_slice_keeps_an_earlier_timer"
        says "earlier timer must win over later slice"];
    /// `restrict` asks `seat.cpu` instead of `taken_by` written under CpuL (point 1).
    RestrictAsksSeatCpu => ["carrick-kernel model::turns::a_thread_is_moved_wherever_it_is"
        says "sleeps for ever"];
    /// `restrict` leaves a queued thread in its old disallowed line (point 2).
    RestrictStaysInOldLine => ["carrick-kernel model::turns::a_thread_is_moved_wherever_it_is"
        says "a CPU takes a thread that may not run there"];
    /// Whoever moves another thread off a CPU doesn't wait until it has gone.
    NobodyWaitsForTheMove => [
        "carrick-kernel model::visits::one_that_computes_is_moved"
            says "a call has returned, and the program goes on where it may not",
        "carrick-ladder threads::whoever_moves_another_one_waits_until_it_has_gone"
            says "the call is over, and the other one is still there"];
    /// It waits in the line of that CPU, and another one may take it from there.
    AnyCpuTakesAVisitor => ["carrick-kernel model::visits::a_third_cpu_has_nothing_to_do"
        says "a call has returned, and the program goes on where it may not"];
    /// The thread has left just before the caller joined the line. It waits there all the same, and nobody calls that CPU.
    AVisitorDoesntLookAgain => ["carrick-kernel model::visits::one_that_computes_is_moved"
        says "sleeps for ever"];
    /// It joins the line at the end, behind the slices of strangers.
    AVisitorJoinsAtTheEnd => ["carrick-kernel sched::tests::a_visitor_is_the_next_one"
        says "somebody else goes before the visitor"];
    /// Its visit is over, and it may still run only there.
    AVisitorStays => ["carrick-kernel sched::tests::a_visitor_goes_back_to_where_it_may_run"
        says "the visitor doesn't have its own CPUs back"];
    /// A thread is killed on its way to another one's CPU, and waits there all the same, as long as that one's call takes.
    AKilledVisitorWaits => ["carrick-ladder threads::whoever_is_killed_waits_for_no_other_thread"
        says "it has ended, and the other one is still there"];
    /// Somebody says where the visitor may run, and that ends its visit.
    AVisitorGoesElsewhere => ["carrick-kernel model::visits::whoever_waits_is_moved_too"
        says "a call has returned, and the program goes on where it may not"];
    /// Whoever asks where the visitor may run hears of its visit.
    AVisitShows => ["carrick-kernel sched::tests::a_visitor_goes_back_to_where_it_may_run"
        says "its visit shows"];
    /// `notify_for` treats any coming CPU as covering a bound thread (point 3).
    AnyCpuComingWillDo => ["carrick-kernel model::turns::a_bound_thread_ends_the_turn_of_a_common_one"
        says "sleeps for ever"];
    /// `goes` fails to clear `sliced` inside the CpuL hold (point 4).
    SlicedClearedOutsideLock => ["carrick-kernel sched::tests::goes_clears_sliced_when_alone"
        says "goes must clear sliced when alone"];
    /// `hurry` mistakes the first thread of a pinned line for unqueued (point 2).
    HurryTakesFirstForNotQueued => ["carrick-kernel sched::tests::hurry_moves_first_of_pinned_line"
        says "hurry must move first of pinned line"];
    /// A CPU goes to sleep without peeking at the front of other CPUs' pinned lines (subset rule 2).
    SleepsWithoutLookingAtOthers => ["carrick-kernel sched::tests::idle_cpu_steals_front_of_other_pinned_line"
        says "idle cpu must steal front of other pinned line"];
    /// A new turn keeps the previous turn's remaining slice instead of getting a whole slice.
    TurnKeepsOldSlice => ["carrick-ladder threads::each_turn_is_a_whole_slice"
        says "each turn gets a fair share"];
    /// An alarm that rings earlier than needed is rewritten on every switch instead of staying.
    EarlyAlarmIsReplaced => ["carrick-ladder threads::a_pipe_writes_no_extra_alarm"
        says "pipe rounds write one alarm"];
    /// A CPU puts off a wake, and its thread stands with all others. Whoever comes for another one takes this one.
    TheOwedOneWaitsWithAllOthers => ["carrick-kernel model::turns::one_wakes_two_beside_two_sleepers"
        says "a CPU sleeps, and a thread waits that nobody comes for or owes"];
    /// The CPU that owes a wake takes another thread, and still counts on the one that it had.
    ADebtStaysBehindAnother => ["carrick-kernel model::turns::a_bound_one_goes_before_the_owed_one"
        says "a CPU has another thread, and still owes the last one's wake"];
    /// The one that is owed is killed and goes first. The CPU that comes takes it, and nobody comes for the one that this CPU was woken for.
    AKillLeavesTheDebt => ["carrick-kernel sched::tests::a_kill_pays_for_the_owed_one"
        says "a CPU comes for the other one, and this one needs its own"];
    /// A wait that takes a while in a test keeps the CPU all the same. So nobody else gets to do anything in the meantime.
    AWaitLetsNobodyElseRun => ["carrick-ladder another_thread_ends_an_exec_at_its_waits"
        says "the first wait that is too late"];
    /// A CPU finds nobody, and before it sleeps another one keeps a thread, and then has nobody to wake for it.
    AKeptOneIsOverlooked => ["carrick-kernel sched::tests::a_cpu_stays_awake_for_one_that_another_has_kept"
        says "a CPU sleeps, and another one has kept a thread for which it has no time"];
    /// A program wakes another one, and leaves its CPU for that one at the next interrupt.
    APaidDebtTakesTheCpu => ["carrick-kernel model::turns::an_interrupt_beside_a_debt"
        says "a program leaves its CPU for the one that it has woken"];
    /// A CPU puts off a second wake.
    ACpuOwesTwice => ["carrick-kernel model::turns::one_wakes_two_beside_two_sleepers"
        says "a CPU owes two wakes"];
    /// A CPU keeps a thread that may not run there.
    ADebtForWhomItMayNotRun => ["carrick-kernel model::turns::a_waker_sleeps_and_the_other_may_not_run_there"
        says "a CPU takes a thread that may not run there"];
    /// A CPU owes a wake, and its program goes on for good.
    ADebtIsForgotten => ["carrick-ladder debts::a_waker_that_goes_on_pays"
        says "wakes for one that was owed"];
    /// No CPU ever puts off a wake.
    EachWakeCrosses => ["carrick-ladder debts::the_first_wakes_cross"
        says "wakes in a later round"];
    /// A CPU owes a wake and sets no limit, and its program computes.
    ADebtHasNoLimit => ["carrick-ladder debts::the_brake_rings"
        says "alarms for a CPU that owes a wake"];
    /// A long call pauses, and its CPU still owes a wake.
    ALongCallKeepsItsDebt => ["carrick-ladder debts::a_long_call_pays_at_its_first_pause"
        says "wakes before a long call is over"];
    /// A thread sleeps, whenever that is, and it counts as soon.
    EachSleepIsSoon => ["carrick-ladder debts::who_sleeps_late_owes_nothing"
        says "wakes by one that sleeps late"];
    /// A thread has slept soon after one wake, and that's enough.
    OnceIsEnough => ["carrick-ladder debts::the_first_wakes_cross"
        says "wakes in the first three rounds"];
    /// A thread has shown nothing, and its CPU puts off its wake.
    EverybodyMayOwe => ["carrick-ladder debts::the_first_wakes_cross"
        says "wakes in the first three rounds"];
    /// A CPU has put off a wake for nothing, and does it again at the next one.
    AWrongGuessIsForgiven => ["carrick-ladder debts::one_wrong_guess_takes_it_away"
        says "wakes with a wrong guess"];
    /// A thread has waited for nothing, and that changes nothing. So one whose waker is wrong each time loses each time.
    WhatIsLostCostsNothing => [
        "carrick-ladder debts::who_is_wrong_each_time_seldom_owes" says "wakes put off by a program that is wrong each time",
        "carrick-ladder debts::many_who_are_wrong_cost_no_more" says "wakes put off by a program that is wrong each time",
        "carrick-ladder debts::who_loses_its_cpu_isnt_forgiven" says "wakes put off by a program that is wrong each time"];
    /// A thread that nobody has kept yet may lose as much as an old one. A program that makes threads all the time never pays then.
    ANewThreadHasSavedUp => ["carrick-ladder debts::a_new_thread_has_saved_nothing"
        says "wakes for new threads"];
    /// Only one brake of a wait counts. But it can go on for a whole slice, or for as long as the host holds a CPU up.
    ALossHasALimit => [
        "carrick-ladder debts::nobody_loses_more_than_a_twentieth" says "ticks, and waits again",
        "carrick-ladder debts::who_waits_for_long_pays_for_all_of_it" says "wakes before the wait is paid for",
        "carrick-ladder debts::a_call_without_a_pause_is_paid_for" says "wakes before the wait is paid for",
        "carrick-ladder debts::a_debt_that_nobody_can_pay_costs_a_slice" says "wakes before the wait is paid for"];
    /// How long a thread was kept counts as the time that a CPU needs to come.
    AWaitIsACrossing => ["carrick-kernel sched::tests::a_wait_is_no_crossing"
        says "a crossing after a long wait"];
    /// All guesses are right, so nobody ever crosses, and the last crossing was on a busy machine.
    ACrossingIsNeverMeasuredAgain => ["carrick-ladder debts::a_crossing_is_measured_again"
        says "wakes put off by what was measured long ago"];
    /// The CPU that takes a thread leaves the beginning of its wait there. So the next CPU charges it again.
    AWaitIsNeverOver => ["carrick-kernel model::turns::the_waker_goes_on"
        says "a thread has its CPU, and its wait goes on"];
    /// A thread is killed while a CPU keeps it, and nobody knows any more how long it has waited.
    AKillForgetsTheWait => ["carrick-kernel sched::tests::a_wait_is_known_until_a_cpu_takes_the_thread"
        says "it was kept, and then killed"];
    /// The same if it may run elsewhere from now on.
    AMoveForgetsTheWait => ["carrick-kernel sched::tests::a_wait_is_known_until_a_cpu_takes_the_thread"
        says "it was kept, and then moved"];
    /// A thread ends and wakes the one that waits for that. Its CPU puts this off, though a thread's end may take long.
    WhoLeavesOwesToo => ["carrick-ladder debts::who_leaves_owes_nothing"
        says "wakes by the one that leaves"];
    /// A new thread waits for its first run until its maker sleeps, though it has shown nothing and saved nothing.
    AFirstRunIsPutOff => ["carrick-ladder debts::a_loan_begins_and_ends_at_once"
        says "wakes for a child's first run"];
    /// A child gives back the memory that it had on loan, and its CPU puts off the wake of the one that lent it, though the child leaves
    /// and has shown nothing.
    TheEndOfALoanIsPutOff => ["carrick-ladder debts::a_loan_begins_and_ends_at_once"
        says "wakes at the end of a loan"];
    /// The host's answer comes in the middle of a program's call. The wake that it makes counts as the program's, which goes on then.
    TheHostsWakeIsTheProgramsOwn => ["carrick-ladder debts::the_hosts_wake_isnt_the_programs"
        says "wakes by one that has shown it"];
    /// The waker sleeps soon, and that's enough, though the woken one works for long.
    OneIsEnough => ["carrick-ladder debts::who_sleeps_late_owes_nothing"
        says "wakes for one that works for long"];
    /// A CPU has nothing to do, and turns off the alarm that nobody waits for any more. The next thread sets it again.
    AnIdleCpuTakesItsAlarmBack => [
        "carrick-ladder threads::an_idle_cpu_keeps_its_alarm" says "alarms for 20 programs and as many sleeps",
        "carrick-ladder threads::a_pipe_writes_no_extra_alarm" says "pipe rounds write one alarm"];
    /// A thread that is about to run, or gives its CPU away, looks from outside as if somebody had to wake it.
    WhoeverIsBetweenSleeps => ["carrick-kernel sched::tests::a_thread_that_a_cpu_has_taken_doesnt_sleep" says "it is about to run"];
    /// A CPU's answer starts something at the host, and the CPU sleeps after it. Nobody has told the host.
    AnAnswerRingsForNobody => ["carrick-ladder an_answer_rings_for_what_it_starts" says "bells of an answer"];
    /// A thread gets a CPU, and nobody outside can see that. So a tool on the host takes a stack for whole that changed while it read it.
    ATurnLeavesNoTrace => ["carrick-ladder a_turn_on_a_cpu_leaves_a_trace" says "a turn that nobody can see"];
}
