//! What a run says: as data, as text for people, and as JSON for programs.
//!
//! There are two kinds of facts. [`TheRun`] says what the run was, and no script can change it. [`Tries`] says how it went for one clause.
use crate::{
    ast::{AggName, Line, RowLimit},
    known::{Known, WhyNot},
    the_run::{LockWaits, Missed, Rate, Reached, TheRun},
    value::{Stop, Value, escaped},
};
use carrick_inspect::KernelId;
use carrick_look::RoundsASecond;
use carrick_wire::wrong;
use std::{cmp::Ordering, collections::BTreeMap};

/// The whole answer, with all that it stands on.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct Answer {
    /// Whose addresses these are.
    pub kernel: KernelId,
    /// How long it was, who was seen, and who was missed.
    pub run: TheRun,
    /// What `printf` wrote, in order.
    pub prints: Vec<String>,
    /// There was more, and no room for it.
    pub text_cut: bool,
    /// The clauses with a `printf`, if none of them ever wrote anything.
    pub nothing_printed: Vec<Tries>,
    /// Each table that the script names, in its order, whether anything is in it or not.
    pub tables: Vec<Table>,
    /// More rows than that no table has.
    pub row_limit: RowLimit,
    /// Clauses that stopped in the middle.
    pub errors: Errors,
    /// What the last `exit()` said. `None` if there was none.
    pub exit: Option<i32>,
}
/// Clauses that stopped in the middle, because something wasn't known or because of a division by 0.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Errors {
    /// Bare: so many times.
    pub count: usize,
    /// The first one, in words.
    pub first: Option<String>,
}
impl Errors {
    pub(crate) fn add(&mut self, line: Line, stop: &Stop) {
        self.count = self.count.saturating_add(1);
        self.first
            .get_or_insert_with(|| format!("line {line}: {stop}"));
    }
}
/// How it went for one clause. So an empty table says why it is empty. Whatever a clause does, each event counts once here. Bare: counts of events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tries {
    /// Where the clause begins.
    pub line: Line,
    /// So often its place came, until the script was over.
    pub came: usize,
    /// So often its condition didn't hold.
    pub not_so: usize,
    /// So often it stopped in the middle.
    pub failed: usize,
    /// So often another clause had an `exit()` for the same event, and this one didn't begin.
    pub over: usize,
}
impl Tries {
    pub(crate) fn new(line: Line) -> Tries {
        Tries {
            line,
            came: 0,
            not_so: 0,
            failed: 0,
            over: 0,
        }
    }
    fn say(&self) -> String {
        let line = self.line;
        if self.came == 0 {
            return format!("line {line}: its place never came while the script ran");
        }
        let mut out = format!("line {line}: its place came {}", times(self.came));
        for (count, what) in [
            (self.not_so, "its condition didn't hold"),
            (self.failed, "it stopped with an error"),
            (self.over, "the script was over before its turn"),
        ] {
            if count > 0 {
                out.push_str(&format!(", {} {what}", times(count)));
            }
        }
        out
    }
}
/// Each clause by itself.
fn say_all(tries: &[Tries]) -> String {
    tries.iter().map(Tries::say).collect::<Vec<_>>().join("; ")
}
/// Bare: a count.
fn times(count: usize) -> String {
    if count == 1 {
        "once".into()
    } else {
        format!("{count} times")
    }
}
/// One `@name`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// Empty for a plain `@`.
    pub name: AggName,
    /// Bare: how often each key was counted.
    pub rows: BTreeMap<Vec<Value>, u64>,
    /// Bare: so many counts had a new key when the table was full.
    pub dropped: u64,
    /// The clauses that count here, each once, in the order of the script.
    pub tries: Vec<Tries>,
}
impl Table {
    pub(crate) fn new(name: AggName) -> Table {
        Table {
            name,
            rows: BTreeMap::new(),
            dropped: 0,
            tries: Vec::new(),
        }
    }
    pub(crate) fn count(&mut self, key: Vec<Value>, limit: RowLimit) {
        if let Some(count) = self.rows.get_mut(&key) {
            *count = count.saturating_add(1);
        } else if self.rows.len() < limit.0 {
            self.rows.insert(key, 1);
        } else if !wrong!(ADropIsntShown) {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
    /// The smallest count first, as `dtrace` has them. Rows with the same count come by their keys.
    fn sorted(&self) -> Vec<(&Vec<Value>, u64)> {
        let mut rows: Vec<_> = self.rows.iter().map(|(key, count)| (key, *count)).collect();
        rows.sort_by(|(a, m), (b, n)| m.cmp(n).then_with(|| by_key(a, b)));
        rows
    }
    fn written(&self) -> String {
        let mut out = String::new();
        for (key, count) in self.sorted() {
            for part in key {
                match part {
                    Value::Int(n) => out.push_str(&format!(" {n:>8}")),
                    Value::Long(n) => out.push_str(&format!(" {n:>16}")),
                    Value::Uint(n) => out.push_str(&format!(" {n:>16}")),
                    Value::Str(text) => out.push_str(&format!("  {:<50}", escaped(text))),
                }
            }
            out.push_str(&format!(" {count:>16}\n"));
        }
        out
    }
}
/// As `dtrace` does it: a number below 0 comes after all others.
fn by_key(a: &[Value], b: &[Value]) -> Ordering {
    let pairs = a.iter().zip(b).map(|pair| match pair {
        (Value::Long(a), Value::Long(b)) if wrong!(WideKeysBelowZeroComeFirst) => a.cmp(b),
        (Value::Int(a), Value::Int(b)) => a.cast_unsigned().cmp(&b.cast_unsigned()),
        (Value::Long(a), Value::Long(b)) => a.cast_unsigned().cmp(&b.cast_unsigned()),
        (a, b) => a.cmp(b),
    });
    pairs.fold(Ordering::Equal, Ordering::then)
}
impl Missed {
    /// `None` if nothing was missed, and that's certain.
    fn say(&self, what: &str) -> Option<String> {
        let missed = self.missed;
        let why = self.why.iter().filter(|(_, count)| *count > 0);
        let why: Vec<_> = why.map(|(why, count)| format!("{count} {why}")).collect();
        let why = why.join(", ");
        match self.of {
            Known::Is(_) if missed == 0 => None,
            Known::Is(of) => {
                let share = percent(missed, of);
                Some(format!("missed: {missed} of {of} {what} ({share}): {why}"))
            }
            Known::Not(_) if why.is_empty() => {
                Some(format!("missed: nobody knows how many {what}"))
            }
            Known::Not(_) => Some(format!(
                "missed: {missed} {what}, and nobody knows how many more: {why}"
            )),
        }
    }
}
/// Bare: counts. To a tenth.
fn percent(some: usize, all: usize) -> String {
    let (some, all) = (some as u128, (all as u128).max(1));
    let tenths = some.saturating_mul(2000).saturating_add(all);
    let tenths = tenths.checked_div(all.saturating_mul(2)).unwrap_or(0);
    let (whole, tenth) = (tenths.checked_div(10), tenths.checked_rem(10));
    format!("{}.{}%", whole.unwrap_or(0), tenth.unwrap_or(0))
}
/// How often somebody looked, and how often they wanted to.
fn rate(rate: &Rate) -> String {
    match (rate.reached, rate.wanted) {
        (Known::Is(Reached(reached)), Known::Is(RoundsASecond(wanted))) => {
            format!("{reached:.1} rounds a second of {wanted}")
        }
        (Known::Is(Reached(reached)), Known::Not(why)) => {
            format!("{reached:.1} rounds a second, and how many were wanted isn't known ({why})")
        }
        (Known::Not(why), Known::Is(RoundsASecond(wanted))) => {
            format!("rounds a second not known ({why}), and {wanted} were wanted")
        }
        (Known::Not(why), Known::Not(_)) => format!("rounds a second not known ({why})"),
    }
}
/// More than 5 % too few.
fn too_few(rate: &Rate) -> bool {
    match (rate.reached, rate.wanted) {
        (Known::Is(Reached(reached)), Known::Is(RoundsASecond(wanted))) => {
            reached < f64::from(wanted.get()) * 0.95
        }
        (Known::Not(_), _) | (_, Known::Not(_)) => false,
    }
}

impl Answer {
    /// What `dtrace -q` would write, to the letter but for control characters and backslashes in a text (see `help()`): what `printf` wrote, an empty line, and the tables without their names.
    pub fn to_dtrace_text(&self) -> String {
        let tables: String = self.tables.iter().map(Table::written).collect();
        format!("{}\n{tables}", self.prints.concat())
    }
    /// For people: each table with its name, and then all that the answer stands on, and what is missing.
    pub fn to_text(&self) -> String {
        let mut out = self.prints.concat();
        let mut line = |text: String| {
            out.push_str(&text);
            out.push('\n')
        };
        line(String::new());
        for table in &self.tables {
            let (name, dropped) = (&table.name, table.dropped);
            if !table.rows.is_empty() {
                line(name.to_string());
                line(table.written().trim_end_matches('\n').to_owned());
            } else if !wrong!(AnEmptyTableIsntSaid) {
                line(format!("{name} is empty: {}", say_all(&table.tries)));
            }
            if dropped > 0 {
                let limit = self.row_limit.0;
                line(format!(
                    "dropped: {dropped} counts for {name}, which has no more than {limit} rows"
                ));
            }
        }
        if !self.nothing_printed.is_empty() {
            let why = say_all(&self.nothing_printed);
            line(format!("printf() wrote nothing: {why}"));
        }
        if self.text_cut && !wrong!(CutTextIsntSaid) {
            line("cut: printf() wrote more than there is room for".into());
        }
        if let Some(first) = &self.errors.first {
            line(format!("errors: {} (first: {first})", self.errors.count));
        }
        if let Some(limit) = self.run.time_ran_out()
            && !wrong!(TheTimeLimitIsntSaid)
            && (self.prints.is_empty() || !wrong!(TheTimeLimitIsntSaidBesideText))
        {
            line(format!("stopped: the script went on for {limit}"));
        }
        if let Known::Is(LockWaits { not_known, .. }) = self.run.lock_waits()
            && not_known > 0
        {
            line(format!(
                "not known: whether {not_known} CPU samples in the kernel waited for a spinlock"
            ));
        }
        let cpus = match self.run.cpus() {
            Known::Is(cpus) => {
                let missed = [
                    cpus.missed.say("CPU samples"),
                    cpus.rounds_missed.say("rounds"),
                ];
                missed.into_iter().flatten().for_each(&mut line);
                if too_few(&cpus.rate) {
                    line("warning: more than 5% fewer rounds than wanted".into());
                }
                let rate = rate(&cpus.rate);
                format!("CPU samples={}, {rate}", cpus.samples)
            }
            Known::Not(why) => format!("CPU samples: {why}"),
        };
        let threads = match self.run.threads() {
            Known::Is(threads) => {
                threads
                    .missed
                    .say("thread samples")
                    .into_iter()
                    .for_each(&mut line);
                if too_few(&threads.rate) && !wrong!(TooFewRoundsOfThreadsArentSaid) {
                    line("warning: more than 5% fewer rounds of threads than wanted".into());
                }
                let (sleeping, ready) = (threads.sleeping, threads.ready);
                let on_a_cpu = threads.on_a_cpu;
                let rate = rate(&threads.rate);
                format!(
                    "thread samples: sleeping={sleeping}, ready={ready}, on a CPU or not started={on_a_cpu}, {rate}"
                )
            }
            Known::Not(why) => format!("thread samples: {why}"),
        };
        line(format!("basis: {cpus}"));
        line(format!("basis: {threads}"));
        if let (Known::Is(waits), Known::Is(cpus)) = (self.run.lock_waits(), self.run.cpus()) {
            let (waited, all) = (waits.waited, cpus.in_the_kernel);
            line(format!(
                "basis: lock_waits={waited} of {all} CPU samples in the kernel"
            ));
        }
        let length = match self.run.length() {
            Known::Is(length) => length.to_string(),
            Known::Not(why) => format!("not known ({why})"),
        };
        let rates = match (self.run.length(), self.run.looked()) {
            (Known::Is(length), Known::Is(looked)) if length != looked => {
                format!(" (the rates are those of all {looked} of looks)")
            }
            (_, _) => String::new(),
        };
        line(format!(
            "basis: length={length}{rates}, kernel={}",
            self.kernel
        ));
        out
    }
    /// For programs. What isn't known is `null`, and never 0.
    pub fn to_json(&self) -> String {
        let rounds = |wanted: &Known<RoundsASecond>| known(wanted, |it| it.0.to_string());
        let reached = |reached: &Known<Reached>| {
            if wrong!(JsonMakesARateOfNothing) && matches!(reached, Known::Not(_)) {
                return "0".into();
            }
            known(reached, |it| format!("{:.3}", it.0))
        };
        let mut length = known(&self.run.length(), |length| length.0.to_string());
        if wrong!(JsonMakesALengthOfNothing) && length == "null" {
            length = "0".into();
        }
        let cpus = known(self.run.cpus(), |cpus| {
            object(&[
                ("samples", cpus.samples.to_string()),
                ("in_the_kernel", cpus.in_the_kernel.to_string()),
                ("wanted_a_second", rounds(&cpus.rate.wanted)),
                ("reached_a_second", reached(&cpus.rate.reached)),
                ("missed", missed(&cpus.missed)),
                ("rounds_missed", missed(&cpus.rounds_missed)),
            ])
        });
        let threads = known(self.run.threads(), |threads| {
            object(&[
                ("sleeping", threads.sleeping.to_string()),
                ("ready", threads.ready.to_string()),
                ("on_a_cpu", threads.on_a_cpu.to_string()),
                ("wanted_a_second", rounds(&threads.rate.wanted)),
                ("reached_a_second", reached(&threads.rate.reached)),
                ("missed", missed(&threads.missed)),
            ])
        });
        let lock_waits = known(&self.run.lock_waits(), |waits| {
            object(&[
                ("waited", waits.waited.to_string()),
                ("not_known", waits.not_known.to_string()),
            ])
        });
        let tables = self.tables.iter().map(|table| {
            let rows = table.sorted().into_iter().map(|(key, count)| {
                let key = key.iter().map(|part| match part {
                    Value::Int(n) => n.to_string(),
                    Value::Long(n) => n.to_string(),
                    Value::Uint(n) => n.to_string(),
                    Value::Str(text) => quoted(text),
                });
                object(&[("key", list(key)), ("count", count.to_string())])
            });
            object(&[
                ("name", quoted(&table.name.0)),
                ("rows", list(rows)),
                ("dropped", table.dropped.to_string()),
                ("tries", list(table.tries.iter().map(tries))),
            ])
        });
        let or_null = |text: Option<String>| text.unwrap_or_else(|| "null".into());
        let time_ran_out = self.run.time_ran_out().map(|limit| limit.0.to_string());
        object(&[
            ("schema", "4".into()),
            ("kernel", quoted(&self.kernel.to_string())),
            ("length_ns", length),
            ("time_ran_out_ns", or_null(time_ran_out)),
            ("exit", or_null(self.exit.map(|code| code.to_string()))),
            ("prints", list(self.prints.iter().map(|text| quoted(text)))),
            ("text_cut", self.text_cut.to_string()),
            (
                "nothing_printed",
                list(self.nothing_printed.iter().map(tries)),
            ),
            ("tables", list(tables)),
            ("errors", self.errors.count.to_string()),
            (
                "first_error",
                or_null(self.errors.first.as_deref().map(quoted)),
            ),
            ("cpus", cpus),
            ("threads", threads),
            ("lock_waits", lock_waits),
        ])
    }
}
/// `null` if it isn't known.
fn known<T>(what: &Known<T>, with: impl FnOnce(&T) -> String) -> String {
    match what {
        Known::Is(value) => with(value),
        Known::Not(_) => "null".into(),
    }
}
fn missed(missed: &Missed) -> String {
    let why = missed
        .why
        .iter()
        .map(|(why, count)| (*why, count.to_string()));
    object(&[
        ("missed", missed.missed.to_string()),
        (
            "of",
            if wrong!(JsonMakesATotalOfNothing) && missed.of == Known::Not(WhyNot::NobodyCouldCount)
            {
                "0".into()
            } else {
                known(&missed.of, usize::to_string)
            },
        ),
        ("why", object(&why.collect::<Vec<_>>())),
    ])
}
fn tries(tries: &Tries) -> String {
    object(&[
        ("line", tries.line.0.to_string()),
        ("came", tries.came.to_string()),
        ("not_so", tries.not_so.to_string()),
        ("failed", tries.failed.to_string()),
        ("over", tries.over.to_string()),
    ])
}
/// The values are JSON already.
fn object(fields: &[(&str, String)]) -> String {
    let fields = fields
        .iter()
        .map(|(name, value)| format!("{}:{value}", quoted(name)));
    format!("{{{}}}", fields.collect::<Vec<_>>().join(","))
}
/// These too.
fn list(all: impl Iterator<Item = String>) -> String {
    format!("[{}]", all.collect::<Vec<_>>().join(","))
}
fn quoted(text: &str) -> String {
    let mut out = String::from('"');
    for one in text.chars() {
        match one {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            one if one.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(one))),
            one => out.push(one),
        }
    }
    out.push('"');
    out
}
