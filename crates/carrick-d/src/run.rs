//! Runs a script over what somebody has seen.
use crate::{
    answer::{Answer, CpuLooks, Errors, LockWaits, Missed, Reached, Table, ThreadLooks, Tries},
    ast::{
        ByteLimit, Clause, DurationNs, Expr, Line, ProbeSpec, Refused, RowLimit, Script, Stmt, Var,
    },
    catalog::Place,
    check::{PrintfChunk, parse_printf_format},
    known::{Known, WhyNot},
    value::{Knows, Stop, Value, code, holds, printed, values},
};
use carrick_inspect::{BadImage, Call, KernelId, KernelImage, Names, StackEnd};
use carrick_look::{Look, Looks, RoundsASecond, State, Why, waits_for};
use carrick_machine::{Missed as CpuMissed, Ticks};
use carrick_wire::wrong;
use std::{collections::BTreeSet, num::NonZeroU64};

/// What a script runs on.
#[derive(Clone, Copy)]
pub struct Seen<'a> {
    /// Where the CPUs and the threads were. [`Looks::watch`] says for how long and how often, and nobody assumes it here.
    pub looks: &'a Looks,
    /// The looks don't say this themselves: no thread in them may mean that none slept, or that nobody looked.
    pub threads: ThreadRounds,
    /// Only `lock:::waits` needs them.
    pub names: Option<&'a KernelNames>,
}
/// Whether somebody went to the threads that are on no CPU. That is a call of its own, apart from the CPUs'.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadRounds {
    /// Nobody did.
    None,
    /// Somebody did.
    Some {
        /// So often a second. It may be another rate than the CPUs'.
        wanted: Known<RoundsASecond>,
        /// Bare: a count of rounds, those without any thread too.
        rounds: usize,
    },
}
/// The names in a kernel's file, and which kernel that is.
pub struct KernelNames {
    kernel: KernelId,
    names: Names,
}
impl KernelNames {
    /// Reads both from one file, so they always belong together.
    pub fn of(image: &KernelImage<'_>) -> Result<KernelNames, BadImage> {
        let (kernel, names) = (image.id(), Names::of(image)?);
        Ok(KernelNames { kernel, names })
    }
    /// Whether this CPU waits for a spinlock.
    fn waits(&self, look: &Look) -> Known<bool> {
        if look.state != State::InTheKernel {
            return Known::Is(false);
        }
        let mut functions = look.stack.calls.iter().map(|call| self.names.at(*call));
        if wrong!(OnlyTheInnermostPlaceCounts) {
            let innermost = functions.next().and_then(|all| all.into_iter().next());
            return Known::Is(innermost.is_some_and(|function| {
                function.is_in("carrick-sync/src/lock.rs") && function.short() == "wait"
            }));
        }
        if waits_for(look, &self.names, 0).is_some() {
            return Known::Is(true);
        }
        // Without a file to a name, the lock's `wait` looks like any other.
        if !functions.any(|all| all.iter().any(|function| function.declared.is_some())) {
            return Known::Not(WhyNot::NobodyCouldSay);
        }
        match look.stack.end {
            StackEnd::Whole => Known::Is(false),
            StackEnd::Cut(why) => Known::Not(WhyNot::StackCut(why)),
        }
    }
}
/// Where a run ends, whatever the script does. An answer that met one of these says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Of one table. More keys than that are counted as dropped.
    pub rows: RowLimit,
    /// Of the guest's time. It needs a [clock](Looks::watch): a few looks by hand have no end but the last one.
    pub time: DurationNs,
    /// Of all that `printf` writes.
    pub text: ByteLimit,
}
impl Default for Limits {
    fn default() -> Self {
        Limits {
            rows: RowLimit(4096),
            time: DurationNs::from_secs(60),
            text: ByteLimit(1 << 20),
        }
    }
}

/// Runs a script. If anything that it wants can't be known, it isn't run at all.
pub fn run(script: &Script, seen: Seen<'_>, limits: &Limits) -> Result<Answer, Refused> {
    let clock = Clock::of(seen.looks);
    fits(seen)?;
    let waits = can_run(script, seen)?;
    let mut run = Run::new(script, seen, *limits, clock)?;
    let end = run.all(waits)?;
    Ok(run.answer(end))
}

/// A moment of the guest's clock.
///
/// Bare: nanoseconds since that clock was 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Moment(u64);
impl Moment {
    fn after(self, DurationNs(time): DurationNs) -> Moment {
        Moment(self.0.saturating_add(time))
    }
    /// `None` if no clock goes that far.
    fn later(self, DurationNs(time): DurationNs) -> Option<Moment> {
        self.0.checked_add(time).map(Moment)
    }
    fn since(self, before: Moment) -> DurationNs {
        DurationNs(self.0.saturating_sub(before.0))
    }
}
/// How the guest's clock runs, and between which two moments somebody looked.
#[derive(Clone, Copy)]
struct Clock {
    hz: NonZeroU64,
    looked: Known<(Moment, Moment)>,
}
impl Clock {
    fn of(looks: &Looks) -> Clock {
        let hz = looks.counter_hz;
        let watch = looks.watch.as_ref();
        let looked = watch.map(|watch| (moment(watch.began, hz), moment(watch.ended, hz)));
        Clock {
            hz,
            looked: Known::or_not(looked, WhyNot::NoClock),
        }
    }
    fn at(&self, ticks: Ticks) -> Moment {
        moment(ticks, self.hz)
    }
}
fn moment(Ticks(ticks): Ticks, hz: NonZeroU64) -> Moment {
    if wrong!(CounterRateIsIgnored) {
        return Moment(ticks);
    }
    let ns = u128::from(ticks).saturating_mul(1_000_000_000);
    let ns = ns.checked_div(u128::from(hz.get())).unwrap_or(0);
    Moment(u64::try_from(ns).unwrap_or(u64::MAX))
}

/// Whether all that is said about the looks can be true at once.
fn fits(seen: Seen<'_>) -> Result<(), Refused> {
    let looks = seen.looks;
    if let Some(watch) = &looks.watch {
        let mut asked = looks.seen.iter().map(|look| look.asked);
        let mut missed = looks.lost.iter().map(|lost| lost.asked);
        let outside = |at: Ticks| at < watch.began || at > watch.ended;
        if watch.began > watch.ended || asked.any(outside) || missed.any(outside) {
            return Err(Refused::looks(
                "Some of these looks are from before they began, or from after they ended",
            ));
        }
    }
    let of_a_thread =
        |why: &Why| matches!(why, Why::Moved(_) | Why::ListChanged | Why::TooManyThreads);
    let any_thread = looks
        .seen
        .iter()
        .any(|look| place_of(look.state) != Place::Cpu)
        || looks.lost.iter().any(|lost| of_a_thread(&lost.why));
    if any_thread
        && matches!(
            seen.threads,
            ThreadRounds::None | ThreadRounds::Some { rounds: 0, .. }
        )
    {
        return Err(Refused::looks(
            "There are threads in these looks, and somebody says that nobody looked at any",
        ));
    }
    Ok(())
}

/// For each look at a CPU, in the order of [`Looks::seen`], whether it waits for a spinlock. Empty if the script doesn't ask.
type Waits = Vec<Known<bool>>;

/// Refuses whatever these looks can't answer.
fn can_run(script: &Script, seen: Seen<'_>) -> Result<Waits, Refused> {
    let looks = seen.looks;
    let cpus = looks.watch.as_ref().map(|watch| watch.wanted);
    let cpus = Known::or_not(cpus, WhyNot::NoClock);
    let threads = match seen.threads {
        ThreadRounds::Some { wanted, .. } => wanted,
        ThreadRounds::None => Known::Not(WhyNot::NobodyLooked),
    };
    let mut waits = Waits::new();
    for clause in &script.clauses {
        let line = clause.line;
        for probe in &clause.probes {
            match probe {
                ProbeSpec::Begin | ProbeSpec::End => {}
                ProbeSpec::Tick { probename, .. } => {
                    if looks.watch.is_none() {
                        let why = "nobody looked by a clock, so nobody knows when a tick was due";
                        return Err(Refused::unavailable(line, probename, why));
                    }
                }
                ProbeSpec::Profile { rate } => {
                    somebody_looked(line, Place::Cpu, looks.rounds())?;
                    same_rate(line, Place::Cpu, *rate, cpus)?;
                }
                ProbeSpec::ThreadsWaits { .. }
                | ProbeSpec::ThreadsReady { .. }
                | ProbeSpec::ThreadsAll => {
                    let rounds = match seen.threads {
                        ThreadRounds::Some { rounds, .. } => rounds,
                        ThreadRounds::None => 0,
                    };
                    for place in probe.places() {
                        somebody_looked(line, *place, rounds)?;
                        let (ProbeSpec::ThreadsWaits { rate } | ProbeSpec::ThreadsReady { rate }) =
                            probe
                        else {
                            continue;
                        };
                        same_rate(line, *place, *rate, threads)?;
                    }
                }
                ProbeSpec::LockWaits => {
                    somebody_looked(line, Place::LockWaits, looks.rounds())?;
                    waits = who_waits(line, seen)?;
                }
            }
        }
    }
    Ok(waits)
}
/// Bare: a count of rounds.
fn somebody_looked(line: Line, place: Place, rounds: usize) -> Result<(), Refused> {
    if rounds > 0 || wrong!(NobodyLookedMeansNone) {
        return Ok(());
    }
    let what = match place {
        Place::Sleeping | Place::Ready => "nobody looked at threads",
        Place::Begin | Place::End | Place::Tick | Place::Cpu | Place::LockWaits => {
            "nobody looked at a CPU"
        }
    };
    Err(Refused::unavailable(line, place.name(), what))
}
fn same_rate(
    line: Line,
    place: Place,
    asked: Option<RoundsASecond>,
    is: Known<RoundsASecond>,
) -> Result<(), Refused> {
    let Some(RoundsASecond(asked)) = asked else {
        return Ok(());
    };
    let why = match is {
        _ if wrong!(AnyRateWillDo) => return Ok(()),
        Known::Is(RoundsASecond(is)) if is == asked => return Ok(()),
        Known::Is(RoundsASecond(is)) => {
            format!("the script wants {asked} a second, and these looks have {is}")
        }
        Known::Not(why) => format!("the script wants {asked} a second, and {why}. Say * for any"),
    };
    Err(Refused::unavailable(line, place.name(), &why))
}
fn who_waits(line: Line, seen: Seen<'_>) -> Result<Waits, Refused> {
    let refused = |why| Err(Refused::unavailable(line, "lock:::waits", why));
    let Some(names) = seen.names else {
        return refused(
            "it needs the kernel's file with lines, as `build_kernel_with_names` makes it",
        );
    };
    if names.kernel != seen.looks.kernel && !wrong!(NamesOfAnotherKernelWillDo) {
        return refused("these are the names of another kernel");
    }
    let waits: Waits = seen
        .looks
        .seen
        .iter()
        .map(|look| names.waits(look))
        .collect();
    let states = seen.looks.seen.iter().map(|look| look.state);
    let mut in_the_kernel = states
        .zip(&waits)
        .filter(|(state, _)| *state == State::InTheKernel);
    let mut any = false;
    let nobody_knows = in_the_kernel.all(|(_, waits)| {
        any = true;
        *waits == Known::Not(WhyNot::NobodyCouldSay)
    });
    if any && nobody_knows && !wrong!(AFileWithoutLinesWillDo) {
        return refused(
            "no function on these stacks has a file: use the kernel's file with lines, as `build_kernel_with_names` makes it",
        );
    }
    Ok(waits)
}

/// Which clause runs for it.
fn place_of(state: State) -> Place {
    match state {
        State::Idle | State::InAProgram | State::InTheKernel => Place::Cpu,
        State::Ready if wrong!(ReadyThreadsSleep) => Place::Sleeping,
        State::Sleeps => Place::Sleeping,
        State::Ready => Place::Ready,
    }
}

/// One event, and all that is known of it.
struct Here<'a> {
    place: Place,
    /// The last part of its name.
    name: Known<&'a str>,
    at: Known<Moment>,
    look: Known<&'a Look>,
}
impl Knows for Here<'_> {
    fn value(&self, var: Var) -> Known<Value> {
        let text = |text: &str| Value::Str(text.to_owned());
        let of_the_look = |with: fn(&Look) -> Known<Value>| match self.look {
            Known::Is(look) => with(look),
            Known::Not(_) if wrong!(ATickIsOnCpuZero) => Known::Is(Value::Int(0)),
            Known::Not(why) => Known::Not(why),
        };
        match var {
            Var::Timestamp => self.at.map(|Moment(ns)| Value::Uint(ns)),
            Var::Probeprov => Known::Is(text(match self.place {
                Place::Begin | Place::End => "dtrace",
                Place::Tick | Place::Cpu => "profile",
                Place::Sleeping | Place::Ready => "threads",
                Place::LockWaits => "lock",
            })),
            Var::Probemod | Var::Probefunc => Known::Is(text("")),
            Var::Probename => self.name.map(text),
            Var::Cpu => of_the_look(|look| {
                let cpu = look.cpu.and_then(|cpu| i32::try_from(cpu.0).ok());
                Known::or_not(cpu.map(Value::Int), WhyNot::NobodyCouldSay)
            }),
            Var::Tid => of_the_look(|look| {
                let why = match look.state {
                    State::Idle => WhyNot::NoThread,
                    State::InAProgram | State::InTheKernel | State::Sleeps | State::Ready => {
                        WhyNot::NobodyCouldSay
                    }
                };
                let thread = look.thread.map(|thread| Value::Uint(thread.0));
                if thread.is_none() && wrong!(NoThreadIsNumberZero) {
                    return Known::Is(Value::Uint(0));
                }
                Known::or_not(thread, why)
            }),
            Var::Idle => of_the_look(|look| {
                let idle = look.state == State::Idle
                    || (look.state == State::InAProgram && wrong!(ACpuInAProgramIsIdle));
                Known::Is(Value::Int(i32::from(idle)))
            }),
            Var::Caller => of_the_look(caller),
        }
    }
}
/// From where the innermost function was called.
fn caller(look: &Look) -> Known<Value> {
    match (look.state, look.stack.calls.get(1), look.stack.end) {
        (State::Idle | State::InAProgram, ..) => Known::Not(WhyNot::NotInTheKernel),
        (_, Some(Call::At(at) | Call::BackTo(at)), _) if wrong!(CallerIsOneByteOff) => {
            Known::Is(Value::Uint(at.0))
        }
        (_, Some(call), _) => Known::Is(Value::Uint(call.place().0)),
        (_, None, StackEnd::Cut(why)) => Known::Not(WhyNot::StackCut(why)),
        (_, None, StackEnd::Whole) => Known::Not(WhyNot::NobodyCalledIt),
    }
}

/// How a run came to its end, and when.
#[derive(Clone, Copy)]
enum End {
    /// In `BEGIN`, so nothing else has happened.
    AtOnce,
    /// At this moment.
    At(Moment),
    /// After the last look, and nobody knows when that was over.
    AllSeen,
}
/// The names of samples, with the rate that they really have.
struct SampleNames {
    cpu: Known<String>,
    sleeping: Known<String>,
    ready: Known<String>,
}
struct Run<'a> {
    seen: Seen<'a>,
    limits: Limits,
    clock: Clock,
    clauses: Vec<Ready<'a>>,
    /// In the order of the script.
    tables: Vec<Table>,
    /// Bare: which table got a row when. Only a mistake wants to know.
    filled: Vec<usize>,
    prints: Vec<String>,
    /// Bare: a count of bytes.
    printed: usize,
    text_cut: bool,
    errors: Errors,
    exit: Option<i64>,
    /// Bare: counts of samples that the script was given, here and below.
    cpus: usize,
    in_the_kernel: usize,
    sleeping: usize,
    ready: usize,
    waits: Known<LockWaits>,
    /// When the last sample was.
    last: Known<Moment>,
}
/// A clause that can run.
struct Ready<'a> {
    clause: &'a Clause,
    does: Vec<Does<'a>>,
    tries: Tries,
}
enum Does<'a> {
    Count {
        /// Bare: which one in [`Run::tables`].
        table: usize,
        keys: &'a [Expr],
        line: Line,
    },
    Print {
        format: Vec<PrintfChunk>,
        args: &'a [Expr],
        line: Line,
    },
    Exit {
        code: &'a Expr,
        line: Line,
    },
}
/// One more of a count.
fn more(count: &mut usize) {
    *count = count.saturating_add(1);
}

impl<'a> Run<'a> {
    fn new(
        script: &'a Script,
        seen: Seen<'a>,
        limits: Limits,
        clock: Clock,
    ) -> Result<Run<'a>, Refused> {
        // Every table is there from the start, in the order of the script. So one that stays empty can't go missing.
        let (mut tables, mut clauses) = (Vec::<Table>::new(), Vec::new());
        for clause in &script.clauses {
            let mut does = Vec::new();
            for stmt in &clause.body {
                does.push(match stmt {
                    Stmt::AggCount { name, keys, line } => {
                        let known = tables.iter().position(|table| table.name == *name);
                        let table = known.unwrap_or(tables.len());
                        if known.is_none() {
                            tables.push(Table::new(name.clone()));
                        }
                        let line = *line;
                        Does::Count { table, keys, line }
                    }
                    Stmt::Printf { format, args, line } => Does::Print {
                        format: parse_printf_format(format, *line)?,
                        args,
                        line: *line,
                    },
                    Stmt::Exit { code, line } => Does::Exit { code, line: *line },
                });
            }
            clauses.push(Ready {
                clause,
                does,
                tries: Tries::default(),
            });
        }
        Ok(Run {
            seen,
            limits,
            clock,
            clauses,
            tables,
            filled: Vec::new(),
            prints: Vec::new(),
            printed: 0,
            text_cut: false,
            errors: Errors::default(),
            exit: None,
            cpus: 0,
            in_the_kernel: 0,
            sleeping: 0,
            ready: 0,
            waits: Known::Not(WhyNot::TheScriptDidntAsk),
            last: Known::Not(WhyNot::NobodyLooked),
        })
    }

    /// `BEGIN`, then samples and ticks by time, then `END`.
    fn all(&mut self, waits: Waits) -> Result<End, Refused> {
        let asks_for_locks = self.asks_for(Place::LockWaits);
        if asks_for_locks || wrong!(ACountThatNobodyMadeIsZero) {
            self.waits = Known::Is(LockWaits::default());
        }
        let nobody = Known::Not(WhyNot::NobodyLooked);
        self.event(&Here {
            place: Place::Begin,
            name: Known::Is("BEGIN"),
            at: self.clock.looked.map(|(began, _)| began),
            look: nobody,
        });
        let end = if self.exit.is_some() {
            End::AtOnce
        } else {
            self.until_the_end(&waits)
        };
        let at = match end {
            End::At(_) if wrong!(EndHasTheLastSamplesTime) => self.last,
            End::At(at) => Known::Is(at),
            End::AtOnce => self.clock.looked.map(|(began, _)| began),
            End::AllSeen => Known::Not(WhyNot::NoClock),
        };
        self.event(&Here {
            place: Place::End,
            name: Known::Is("END"),
            at,
            look: nobody,
        });
        Ok(end)
    }
    fn asks_for(&self, place: Place) -> bool {
        let mut probes = self.clauses.iter().flat_map(|ready| &ready.clause.probes);
        probes.any(|probe| probe.places().contains(&place))
    }

    fn until_the_end(&mut self, waits: &Waits) -> End {
        let clock = self.clock;
        let time = self.limits.time;
        // Without a clock there are no ticks, and nothing stops the looks before the last one.
        let (began, stop) = match clock.looked {
            Known::Is((began, ended)) => (began, Some(ended.min(began.after(time)))),
            Known::Not(_) => (Moment(0), None),
        };
        let none = Known::Not(WhyNot::TheScriptDidntAsk);
        let waits = waits.iter().copied().chain(std::iter::repeat(none));
        let mut samples: Vec<(&'a Look, Known<bool>)> =
            self.seen.looks.seen.iter().zip(waits).collect();
        // The order within a round stays.
        if !wrong!(SamplesArentSortedByTime) {
            samples.sort_by_key(|(look, _)| look.asked);
        }
        let mut samples = samples.into_iter().peekable();
        let mut ticks = self.ticks(began);
        let names = self.names();
        loop {
            let in_time = |at: Moment| stop.is_none_or(|stop| at <= stop);
            let sample = samples.peek().map(|(look, _)| clock.at(look.asked));
            let sample = sample.filter(|at| in_time(*at));
            if sample.is_none() && wrong!(TicksStopAtTheLastSample) {
                break;
            }
            // Of those that are due next, the one that the script names first. It comes before a sample of the same moment.
            let due = ticks.iter_mut().filter_map(|tick| Some((tick.due?, tick)));
            let due =
                due.filter(|(at, _)| in_time(*at) && sample.is_none_or(|sample| *at <= sample));
            let at = if let Some((at, tick)) = due.min_by_key(|(at, _)| *at) {
                tick.due = at.later(tick.every);
                self.event(&Here {
                    place: Place::Tick,
                    name: Known::Is(tick.name),
                    at: Known::Is(at),
                    look: Known::Not(WhyNot::NobodyLooked),
                });
                at
            } else if let (Some(at), Some((look, waits))) = (sample, samples.next()) {
                self.sample(look, waits, at, &names);
                at
            } else {
                break;
            };
            if self.exit.is_some() {
                return End::At(at);
            }
        }
        stop.map_or(End::AllSeen, End::At)
    }
    fn ticks(&self, began: Moment) -> Vec<Tick<'a>> {
        let mut ticks = Vec::<Tick<'a>>::new();
        for probe in self.clauses.iter().flat_map(|ready| &ready.clause.probes) {
            if let ProbeSpec::Tick {
                interval,
                probename,
            } = probe
            {
                let is_there = ticks.iter().any(|tick| tick.name == probename);
                if !is_there || wrong!(TwoTicksFireTwice) {
                    ticks.push(Tick {
                        name: probename,
                        every: *interval,
                        due: began.later(*interval),
                    });
                }
            }
        }
        ticks
    }
    /// `None` of the rate means that nobody knows what the place would be called.
    fn names(&self) -> SampleNames {
        let cpus = self.seen.looks.watch.as_ref().map(|watch| watch.wanted);
        let cpus = Known::or_not(cpus, WhyNot::NoClock);
        let threads = match self.seen.threads {
            ThreadRounds::Some { wanted, .. } => wanted,
            ThreadRounds::None => Known::Not(WhyNot::NobodyLooked),
        };
        SampleNames {
            cpu: cpus.map(|RoundsASecond(rate)| format!("profile-{rate}")),
            sleeping: threads.map(|RoundsASecond(rate)| format!("waits-{rate}")),
            ready: threads.map(|RoundsASecond(rate)| format!("ready-{rate}")),
        }
    }
    fn sample(&mut self, look: &'a Look, waits: Known<bool>, at: Moment, names: &SampleNames) {
        self.last = Known::Is(at);
        let place = place_of(look.state);
        let name = match place {
            Place::Sleeping => {
                more(&mut self.sleeping);
                &names.sleeping
            }
            Place::Ready => {
                more(&mut self.ready);
                &names.ready
            }
            Place::Begin | Place::End | Place::Tick | Place::Cpu | Place::LockWaits => {
                more(&mut self.cpus);
                &names.cpu
            }
        };
        let name = match name {
            Known::Is(name) => Known::Is(name.as_str()),
            Known::Not(why) => Known::Not(*why),
        };
        let mut here = Here {
            place,
            name,
            at: Known::Is(at),
            look: Known::Is(look),
        };
        if look.state == State::InTheKernel {
            more(&mut self.in_the_kernel);
        }
        self.event(&here);
        if self.exit.is_some() {
            return;
        }
        if let Known::Is(count) = &mut self.waits {
            match waits {
                Known::Is(true) => more(&mut count.waited),
                Known::Is(false) => return,
                Known::Not(WhyNot::TheScriptDidntAsk) => return,
                Known::Not(_) => return more(&mut count.not_known),
            }
            here.place = Place::LockWaits;
            here.name = Known::Is("waits");
            self.event(&here);
        }
    }

    /// Runs every clause of this place, in the order of the script. After an `exit()` no other clause begins, but for `END`.
    fn event(&mut self, here: &Here<'_>) {
        let mut clauses = std::mem::take(&mut self.clauses);
        let is_the_end = here.place == Place::End;
        for ready in &mut clauses {
            let (clause, does) = (ready.clause, &ready.does);
            let is_for_it = |probe: &ProbeSpec| match probe {
                ProbeSpec::Tick { probename, .. } => {
                    here.place == Place::Tick && here.name == Known::Is(probename.as_str())
                }
                ProbeSpec::Begin
                | ProbeSpec::End
                | ProbeSpec::Profile { .. }
                | ProbeSpec::ThreadsWaits { .. }
                | ProbeSpec::ThreadsReady { .. }
                | ProbeSpec::ThreadsAll
                | ProbeSpec::LockWaits => probe.places().contains(&here.place),
            };
            if !clause.probes.iter().any(is_for_it) {
                continue;
            }
            if self.exit.is_some() && !is_the_end {
                break;
            }
            more(&mut ready.tries.came);
            if let Err((line, stop)) = self.clause(clause, does, here, &mut ready.tries) {
                more(&mut ready.tries.failed);
                self.errors.add(line, &stop);
            }
        }
        self.clauses = clauses;
    }
    fn clause(
        &mut self,
        clause: &Clause,
        does: &[Does<'_>],
        here: &Here<'_>,
        tries: &mut Tries,
    ) -> Result<(), (Line, Stop)> {
        if let Some(condition) = &clause.predicate
            && !holds(condition, here).map_err(|stop| (clause.line, stop))?
            && !wrong!(AConditionIsAlwaysTrue)
        {
            more(&mut tries.not_so);
            return Ok(());
        }
        for one in does {
            match one {
                Does::Count { table, keys, line } => {
                    let keys = values(keys, here).map_err(|stop| (*line, stop))?;
                    if wrong!(TablesComeAsTheyFill) && !self.filled.contains(table) {
                        self.filled.push(*table);
                    }
                    if let Some(table) = self.tables.get_mut(*table) {
                        table.count(keys, self.limits.rows);
                    }
                }
                Does::Print { format, args, line } => {
                    let text = values(args, here).and_then(|args| printed(format, &args));
                    self.print(text.map_err(|stop| (*line, stop))?);
                }
                Does::Exit { code: expr, line } => {
                    self.exit = Some(code(expr, here).map_err(|stop| (*line, stop))?);
                }
            }
        }
        Ok(())
    }
    /// Once one piece had no room, none after it is written either. So what is there is the beginning, without a hole.
    fn print(&mut self, text: String) {
        let all = self.printed.saturating_add(text.len());
        if self.text_cut || all > self.limits.text.0 {
            self.text_cut = true;
            return;
        }
        self.printed = all;
        self.prints.push(text);
    }

    fn answer(mut self, end: End) -> Answer {
        let looks = self.seen.looks;
        for ready in &self.clauses {
            for does in &ready.does {
                if let Does::Count { table, .. } = does
                    && let Some(table) = self.tables.get_mut(*table)
                {
                    table.tries.add(&ready.tries);
                }
            }
        }
        if wrong!(TablesComeAsTheyFill) {
            let filled = self.filled.iter();
            let filled = filled.filter_map(|table| self.tables.get(*table).cloned());
            self.tables = filled.collect();
        }
        let prints = self.clauses.iter().filter(|ready| {
            let mut does = ready.does.iter();
            does.any(|does| matches!(does, Does::Print { .. }))
        });
        let mut nothing_printed = None::<Tries>;
        for ready in prints {
            nothing_printed.get_or_insert_default().add(&ready.tries);
        }
        let nothing_printed = nothing_printed.filter(|_| self.prints.is_empty() && !self.text_cut);

        let length = self.clock.looked.map(|(began, ended)| match end {
            _ if wrong!(TheLengthGoesOnAfterTheEnd) => ended.since(began),
            End::AtOnce => began.since(began),
            End::At(at) => at.since(began),
            End::AllSeen => ended.since(began),
        });
        let ran_out = self
            .clock
            .looked
            .map(|(began, ended)| self.exit.is_none() && ended > began.after(self.limits.time));
        let cpus = if looks.rounds() == 0 {
            Known::Not(WhyNot::NobodyLooked)
        } else {
            let watch = looks.watch.as_ref();
            Known::Is(CpuLooks {
                samples: self.cpus,
                in_the_kernel: self.in_the_kernel,
                wanted: Known::or_not(watch.map(|watch| watch.wanted), WhyNot::NoClock),
                reached: self.reached(looks.rounds()),
                missed: self.cpus_missed(end),
                rounds_missed: self.rounds_missed(end),
            })
        };
        let threads = match self.seen.threads {
            ThreadRounds::None => Known::Not(WhyNot::NobodyLooked),
            ThreadRounds::Some { wanted, rounds } => Known::Is(ThreadLooks {
                sleeping: self.sleeping,
                ready: self.ready,
                wanted,
                reached: self.reached(rounds),
                missed: self.threads_missed(end),
            }),
        };
        Answer {
            kernel: looks.kernel,
            length,
            time_ran_out: match ran_out {
                Known::Is(true) => Some(self.limits.time),
                Known::Is(false) | Known::Not(_) => None,
            },
            prints: self.prints,
            text_cut: self.text_cut,
            nothing_printed,
            tables: self.tables,
            row_limit: self.limits.rows,
            errors: self.errors,
            exit: self.exit,
            cpus,
            threads,
            lock_waits: self.waits,
        }
    }
    /// Over all of the time that somebody looked. Bare: a count of rounds.
    fn reached(&self, rounds: usize) -> Known<Reached> {
        let Known::Is((began, ended)) = self.clock.looked else {
            return Known::Not(WhyNot::NoClock);
        };
        if wrong!(TheRateThatWasWantedWasReached)
            && let Some(watch) = &self.seen.looks.watch
        {
            return Known::Is(Reached(f64::from(watch.wanted.0.get())));
        }
        let DurationNs(took) = ended.since(began);
        if took == 0 {
            return Known::Not(WhyNot::NoClock);
        }
        let took = took as f64 / 1e9;
        Known::Is(Reached(rounds as f64 / took))
    }
    /// Whether it happened before the script was over.
    fn before(&self, asked: Ticks, end: End) -> bool {
        match end {
            End::AtOnce => false,
            End::At(Moment(end)) if wrong!(LossesAfterTheEndCount) => {
                self.clock.at(asked) <= Moment(end.saturating_mul(2))
            }
            End::At(end) => self.clock.at(asked) <= end,
            End::AllSeen => true,
        }
    }
    /// How many looks there were at these before the end. That is all of the last round too, whoever in it the script still got.
    fn looked(&self, end: End, at: impl Fn(Place) -> bool) -> usize {
        let looks = self.seen.looks.seen.iter();
        let these = looks.filter(|look| at(place_of(look.state)) && self.before(look.asked, end));
        these.count()
    }
    fn cpus_missed(&self, end: End) -> Missed {
        let lost = self.seen.looks.lost.iter();
        let (mut late, mut not_running, mut refused) = (0usize, 0, 0);
        for lost in lost.filter(|lost| self.before(lost.asked, end)) {
            if let Why::Cpu(_, why) = &lost.why {
                more(match why {
                    CpuMissed::Late if wrong!(LateCpusArentRunning) => &mut not_running,
                    CpuMissed::Late => &mut late,
                    CpuMissed::NotRunning => &mut not_running,
                    CpuMissed::Refused(_) => &mut refused,
                })
            }
        }
        let missed = [late, not_running, refused]
            .into_iter()
            .fold(0, usize::saturating_add);
        let seen = self.looked(end, |place| {
            place == Place::Cpu || wrong!(OneShareForCpusAndThreads)
        });
        Missed {
            missed,
            of: Known::Is(missed.saturating_add(seen)),
            why: vec![
                ("late", late),
                ("not running", not_running),
                ("refused by the host", refused),
            ],
        }
    }
    fn threads_missed(&self, end: End) -> Missed {
        let lost = self.seen.looks.lost.iter();
        let (mut moved, mut changed, mut too_many) = (0usize, 0, 0);
        for lost in lost.filter(|lost| self.before(lost.asked, end)) {
            match &lost.why {
                Why::Moved(_) => more(&mut moved),
                Why::ListChanged => more(&mut changed),
                Why::TooManyThreads => more(&mut too_many),
                Why::Cpu(..) | Why::LeftOut(_) => {}
            }
        }
        let seen = self.looked(end, |place| place != Place::Cpu);
        let can_count = (changed == 0 && too_many == 0) || wrong!(AShareOfWhatNobodyCounted);
        Missed {
            missed: moved,
            of: if can_count {
                Known::Is(moved.saturating_add(seen))
            } else {
                Known::Not(WhyNot::NobodyCouldCount)
            },
            why: vec![
                ("moved meanwhile", moved),
                ("rounds in which their list changed", changed),
                ("rounds with too many of them", too_many),
            ],
        }
    }
    /// Rounds that were due while whoever asks was held up. That is noticed later, so one that was noticed after the end may be from before it.
    fn rounds_missed(&self, end: End) -> Missed {
        let looks = self.seen.looks;
        let (mut missed, mut in_doubt) = (0u64, false);
        for lost in &looks.lost {
            let Why::LeftOut(rounds) = lost.why else {
                continue;
            };
            if self.before(lost.asked, end) {
                missed = missed.saturating_add(rounds);
            } else if let (End::At(end), Some(watch)) = (end, &looks.watch) {
                let every = 1_000_000_000u64.checked_div(u64::from(watch.wanted.0.get()));
                let every = every.unwrap_or(0);
                // The first of them was due by so much earlier, and each may have been late itself.
                let earlier = every.saturating_mul(rounds.saturating_add(1));
                let first = self.clock.at(lost.asked).0.saturating_sub(earlier);
                in_doubt |= Moment(first) <= end;
            }
        }
        let asked: BTreeSet<Ticks> = looks
            .seen
            .iter()
            .filter(|look| place_of(look.state) == Place::Cpu)
            .map(|look| look.asked)
            .chain(
                looks
                    .lost
                    .iter()
                    .filter(|lost| matches!(lost.why, Why::Cpu(..)))
                    .map(|lost| lost.asked),
            )
            .filter(|asked| self.before(*asked, end))
            .collect();
        let missed = usize::try_from(missed).unwrap_or(usize::MAX);
        Missed {
            missed,
            of: if in_doubt {
                Known::Not(WhyNot::NobodyCouldCount)
            } else {
                Known::Is(missed.saturating_add(asked.len()))
            },
            why: vec![("whoever asks was held up", missed)],
        }
    }
}
struct Tick<'a> {
    name: &'a str,
    every: DurationNs,
    /// `None` once the clock can't go that far.
    due: Option<Moment>,
}
