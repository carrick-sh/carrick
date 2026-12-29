//! Runs a script over what somebody has seen.
use crate::{
    answer::{Answer, Errors, Table, Tries},
    ast::{
        ByteLimit, Clause, DurationNs, Expr, Line, ProbeSpec, Refused, RowLimit, Script, Stmt, Var,
    },
    catalog::Place,
    check::{PrintfChunk, parse_printf_format},
    known::{Known, WhyNot},
    the_run::{Clock, Moment, Sample, Samples, Stopped, TheRun, more, place_of},
    value::{Knows, Stop, Value, code, holds, printed, values},
};
use carrick_inspect::{BadImage, Call, KernelId, KernelImage, Names, StackEnd};
use carrick_look::{Look, Looks, RoundsASecond, State, Why, waits_for};
use carrick_machine::Ticks;
use carrick_wire::wrong;
use std::{collections::BTreeSet, num::NonZeroUsize};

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
        /// Those without any thread too. **The looks can't say this,** so a number that they show to be wrong is refused.
        ///
        /// Bare: a count of rounds.
        rounds: NonZeroUsize,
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
        if wrong!(NobodyWaitsForALock) {
            return Known::Is(false);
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
    fits(seen, clock)?;
    let samples = can_run(script, seen, clock)?;
    let mut run = Run::new(script, seen, *limits, clock)?;
    let stopped = run.all(&samples);
    Ok(run.answer(TheRun::of(seen, &samples, limits.time, stopped)))
}

/// Whether all that is said about the looks can be true at once.
fn fits(seen: Seen<'_>, clock: Clock) -> Result<(), Refused> {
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
    let of_a_thread = |why: &Why| match why {
        Why::Moved(_)
        | Why::ListChanged
        | Why::TooManyThreads
        | Why::ListUnreadable(_)
        | Why::NoList => true,
        Why::Cpu(..) | Why::LeftOut(_) => false,
    };
    let seen_then = looks.seen.iter();
    let seen_then = seen_then.filter(|look| place_of(look.state) != Some(Place::Cpu));
    let lost_then = looks.lost.iter().filter(|lost| of_a_thread(&lost.why));
    let moments = seen_then.map(|look| look.asked);
    let moments: BTreeSet<Ticks> = moments.chain(lost_then.map(|lost| lost.asked)).collect();
    let (wanted, rounds) = match seen.threads {
        ThreadRounds::Some { wanted, rounds } => (wanted, rounds.get()),
        ThreadRounds::None => (Known::Not(WhyNot::NobodyLooked), 0),
    };
    if rounds < moments.len() && !wrong!(AnyNumberOfRoundsWillDo) {
        let moments = moments.len();
        return Err(Refused::looks(&format!(
            "There are threads of {moments} rounds in these looks, and somebody says that there were {rounds}"
        )));
    }
    if let (Known::Is((Moment(began), Moment(ended))), Known::Is(RoundsASecond(wanted))) =
        (clock.looked, wanted)
    {
        // One more nanosecond, because the clock's ticks are rounded down.
        let time = u128::from(ended.saturating_sub(began)).saturating_add(1);
        // Whoever goes to the threads does so by the host's clock, and this time is by the guest's counter. Nobody corrects the counter. The host's
        // clock may be a tenth faster while somebody sets it right: `adjtimex` on Linux takes a tick of up to 1,100,000 / HZ microseconds, and
        // chrony's manual gives the same limit, 100,000 ppm. macOS allows less. So more than this isn't a clock's doing.
        let time = if wrong!(TheTwoClocksAreOne) {
            time
        } else {
            time.saturating_add(time.div_ceil(10))
        };
        let due = time.saturating_mul(u128::from(wanted.get()));
        let due = due.checked_div(1_000_000_000).unwrap_or(0);
        // The first one is due at once.
        let due = due.saturating_add(1);
        if rounds as u128 > due && !wrong!(AnyNumberOfRoundsWillDo) {
            return Err(Refused::looks(&format!(
                "Somebody says that there were {rounds} rounds of threads, and {wanted} a second make no more than {due} in this time, even by a clock that is a tenth faster"
            )));
        }
    }
    Ok(())
}

/// Refuses whatever these looks can't answer.
fn can_run<'a>(script: &Script, seen: Seen<'a>, clock: Clock) -> Result<Samples<'a>, Refused> {
    let looks = seen.looks;
    let cpus = looks.watch.as_ref().map(|watch| watch.wanted);
    let cpus = Known::or_not(cpus, WhyNot::NoClock);
    let (threads, thread_rounds) = match seen.threads {
        ThreadRounds::Some { wanted, rounds } => (wanted, rounds.get()),
        ThreadRounds::None => (Known::Not(WhyNot::NobodyLooked), 0),
    };
    let mut waits = None;
    for clause in &script.clauses {
        let line = clause.line;
        for probe in &clause.probes {
            let name = probe.to_string();
            match probe {
                ProbeSpec::Begin | ProbeSpec::End => {}
                ProbeSpec::Tick { probename, .. } => {
                    if looks.watch.is_none() {
                        let why = "nobody looked by a clock, so nobody knows when a tick was due";
                        return Err(Refused::unavailable(line, probename, why));
                    }
                }
                ProbeSpec::Profile { rate } => {
                    somebody_looked(line, &name, "a CPU", looks.rounds())?;
                    same_rate(line, &name, *rate, cpus)?;
                }
                ProbeSpec::ThreadsWaits { rate } | ProbeSpec::ThreadsReady { rate } => {
                    somebody_looked(line, &name, "threads", thread_rounds)?;
                    same_rate(line, &name, *rate, threads)?;
                }
                ProbeSpec::ThreadsAll => {
                    somebody_looked(line, &name, "threads", thread_rounds)?;
                }
                ProbeSpec::LockWaits => {
                    somebody_looked(line, &name, "a CPU", looks.rounds())?;
                    waits = Some(who_waits(line, seen)?);
                }
            }
        }
    }
    let asks_for_locks = waits.is_some();
    let waits = waits.unwrap_or_default().into_iter();
    let nobody_asked = std::iter::repeat(Known::Not(WhyNot::TheScriptDidntAsk));
    let all = looks.seen.iter().zip(waits.chain(nobody_asked));
    let all = all.map(|(look, waits)| Sample {
        look,
        at: clock.at(look.asked),
        waits,
    });
    let mut all: Vec<_> = all.collect();
    // The order within a round stays.
    if !wrong!(SamplesArentSortedByTime) {
        all.sort_by_key(|sample| sample.at);
    }
    Ok(Samples {
        all,
        asks_for_locks,
    })
}
/// Bare: a count of rounds.
fn somebody_looked(line: Line, name: &str, at: &str, rounds: usize) -> Result<(), Refused> {
    if rounds > 0 || wrong!(NobodyLookedMeansNone) {
        return Ok(());
    }
    Err(Refused::unavailable(
        line,
        name,
        &format!("nobody looked at {at}"),
    ))
}
pub(crate) fn same_rate(
    line: Line,
    name: &str,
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
    Err(Refused::unavailable(line, name, &why))
}
/// For each look, in the order of [`Looks::seen`], whether it waits for a spinlock.
fn who_waits(line: Line, seen: Seen<'_>) -> Result<Vec<Known<bool>>, Refused> {
    let refused = |why| Err(Refused::unavailable(line, "lock:::waits", why));
    let Some(names) = seen.names else {
        return refused(
            "it needs the kernel's file with lines, as `build_kernel_with_names` makes it",
        );
    };
    if names.kernel != seen.looks.kernel && !wrong!(NamesOfAnotherKernelWillDo) {
        return refused("these are the names of another kernel");
    }
    let waits: Vec<_> = seen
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
                let cpu = look.cpu.and_then(|cpu| match i32::try_from(cpu.0) {
                    Err(_) if wrong!(ACpuThatIsTooBigIsZero) => Some(0),
                    cpu => cpu.ok(),
                });
                Known::or_not(cpu.map(Value::Int), WhyNot::NobodyCouldSay)
            }),
            Var::Tid => of_the_look(|look| {
                let why = match look.state {
                    State::Idle => WhyNot::NoThread,
                    State::InAProgram
                    | State::InTheKernel
                    | State::Sleeps
                    | State::Ready
                    | State::HasACpu => WhyNot::NobodyCouldSay,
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
    exit: Option<i32>,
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
                tries: Tries::new(clause.line),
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
        })
    }

    /// `BEGIN`, then samples and ticks by time, then `END`. Where the script stopped is settled before `END`, which may have an `exit()` of its own.
    fn all(&mut self, samples: &Samples<'a>) -> Stopped {
        let nobody = Known::Not(WhyNot::NobodyLooked);
        let began = self.clock.looked.map(|(began, _)| began);
        self.event(&Here {
            place: Place::Begin,
            name: Known::Is("BEGIN"),
            at: began,
            look: nobody,
        });
        let mut stopped = if self.exit.is_some() {
            Stopped::ByExit { at: began, came: 0 }
        } else {
            self.until_the_end(samples)
        };
        let at = match stopped {
            _ if wrong!(EndHasTheLastSamplesTime) => {
                Known::or_not(samples.all.last().map(|last| last.at), WhyNot::NobodyLooked)
            }
            Stopped::ByExit { at, .. } => at,
            Stopped::Never => self.clock.latest(self.limits.time),
        };
        self.event(&Here {
            place: Place::End,
            name: Known::Is("END"),
            at,
            look: nobody,
        });
        if let (Stopped::Never, Some(_)) = (stopped, self.exit)
            && wrong!(AnExitInEndHidesTheLimit)
        {
            let came = samples.all.iter().filter(|sample| match at {
                Known::Is(at) => sample.at <= at,
                Known::Not(_) => true,
            });
            let came = came.count();
            stopped = Stopped::ByExit { at, came };
        }
        stopped
    }

    fn until_the_end(&mut self, samples: &Samples<'a>) -> Stopped {
        // Without a clock there are no ticks, and nothing stops the looks before the last one.
        let (began, latest) = match (self.clock.looked, self.clock.latest(self.limits.time)) {
            (Known::Is((began, _)), Known::Is(latest)) => (began, Some(latest)),
            (Known::Not(_), _) | (_, Known::Not(_)) => (Moment(0), None),
        };
        let mut left = samples.all.iter().peekable();
        let mut came = 0;
        let mut ticks = self.ticks(began);
        let names = self.names();
        loop {
            let in_time = |at: Moment| latest.is_none_or(|latest| at <= latest);
            let sample = left.peek().map(|sample| sample.at);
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
            } else if let (Some(at), Some(sample)) = (sample, left.next()) {
                more(&mut came);
                self.sample(sample, &names);
                at
            } else {
                break;
            };
            if self.exit.is_some() {
                let at = Known::Is(at);
                return Stopped::ByExit { at, came };
            }
        }
        Stopped::Never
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
    fn sample(&mut self, sample: &Sample<'a>, names: &SampleNames) {
        let Some(place) = place_of(sample.look.state) else {
            return;
        };
        let name = match place {
            Place::Sleeping => &names.sleeping,
            Place::Ready => &names.ready,
            Place::Begin | Place::End | Place::Tick | Place::Cpu | Place::LockWaits => &names.cpu,
        };
        let name = match name {
            Known::Is(name) => Known::Is(name.as_str()),
            Known::Not(why) => Known::Not(*why),
        };
        let mut here = Here {
            place,
            name,
            at: Known::Is(sample.at),
            look: Known::Is(sample.look),
        };
        self.event(&here);
        if sample.waits == Known::Is(true) {
            here.place = Place::LockWaits;
            here.name = Known::Is("waits");
            self.event(&here);
        }
    }

    /// Runs every clause of this place, in the order of the script. After an `exit()` no other clause begins, but for `END`. The others' turn would
    /// have come, so that's counted.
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
            more(&mut ready.tries.came);
            if self.exit.is_some() && !is_the_end {
                if wrong!(OnlyOneTurnIsOver) {
                    ready.tries.over = 1;
                } else {
                    more(&mut ready.tries.over);
                }
                if wrong!(WhoseTurnNeverCameIsntCounted) {
                    ready.tries = Tries::new(clause.line);
                }
                continue;
            }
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

    fn answer(mut self, run: TheRun) -> Answer {
        for ready in &self.clauses {
            let mut tables = BTreeSet::new();
            for does in &ready.does {
                // Once for each clause, however often it counts here.
                if let Does::Count { table: number, .. } = does
                    && (tables.insert(*number) || wrong!(AClauseCountsForEachOfItsCounts))
                    && let Some(table) = self.tables.get_mut(*number)
                {
                    table.tries.push(ready.tries);
                }
            }
        }
        if wrong!(TablesComeAsTheyFill) {
            let filled = self.filled.iter();
            let filled = filled.filter_map(|table| self.tables.get(*table).cloned());
            self.tables = filled.collect();
        }
        let prints = |ready: &&Ready<'_>| {
            let mut does = ready.does.iter();
            does.any(|does| matches!(does, Does::Print { .. }))
        };
        let nothing_printed = if self.prints.is_empty() && !self.text_cut {
            let prints = self.clauses.iter().filter(prints);
            prints.map(|ready| ready.tries).collect()
        } else {
            Vec::new()
        };
        Answer {
            kernel: self.seen.looks.kernel,
            run,
            prints: self.prints,
            text_cut: self.text_cut,
            nothing_printed,
            tables: self.tables,
            row_limit: self.limits.rows,
            errors: self.errors,
            exit: self.exit,
        }
    }
}
struct Tick<'a> {
    name: &'a str,
    every: DurationNs,
    /// `None` once the clock can't go that far.
    due: Option<Moment>,
}
