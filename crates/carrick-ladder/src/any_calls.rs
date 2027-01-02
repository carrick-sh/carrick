//! Makes every call with random and wrong arguments (#5575). Nobody compares the answers with anything. Whatever comes in, the kernel answers with
//! a result or an error, or ends that program, and it goes on.
//!
//! A [`List`] follows from its seed alone. `programs/any_calls.rs` plays it on carrick, and on nothing else: these calls may do anything to
//! the machine that they are made on.
//!
//! [`Takes`] says which numbers would fit an argument. **What each call takes is read out of the kernel's own source,** where `arguments!`
//! declares it. So there's no second list of the calls, and one that somebody has just written is tried at once.
use crate::{
    programs::{self, TargetArch},
    random::Rng,
    run::{ANSWERS, launch, launch_file},
};
use carrick::{LaunchSpec, Machine, Output, Stdin, Stdio};
use carrick_bare::HangLimit;
use carrick_linux_abi::{Call, aarch64, x86_64};
use carrick_wire::{Cursor, How, Writer, record, wrong};
use std::{
    collections::BTreeMap, fmt, fs, ops::RangeInclusive, path::Path, sync::mpsc::channel, thread,
    time::Duration,
};

/// The calls of a group are made by one child of the player.
pub const GROUP: usize = 16;
pub const GROUPS: usize = 64;
/// So many calls has a list.
pub const STEPS: usize = GROUP * GROUPS;
const RECORD_WORDS: usize = 256;
const PAGE: u64 = 4096;

record! {
    struct Header {
        magic: [u8; 8],
        seed: u64,
    }
    /// One word of the records that the player prepares.
    struct WordOf {
        plus: u64,
        from: u64,
    }
    struct StepOf {
        number: u64,
        from: [u8; 6],
        gap: [u8; 2],
        plus: [u64; 6],
    }
    /// A page of what the player tells. Each says by itself what it is, because nobody knows where the kernel puts it.
    pub struct ToldPage {
        pub magic: [u8; 8],
        /// Bare: as in the list.
        pub seed: u64,
        /// The step of the first answer.
        pub first: u64,
        /// Or [`ToldPage::NOT_YET`], or [`ToldPage::BEGUN`].
        pub answers: [i64; 509],
    }
}
impl ToldPage {
    pub const MAGIC: [u8; 8] = *b"TOLD5575";
    pub const NOT_YET: i64 = i64::MIN;
    pub const BEGUN: i64 = i64::MIN + 1;
}

/// From which everything in a list follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seed(pub u64);
impl fmt::Display for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Lists that are known to stop nobody. A public machine plays these and no others: a seed is all that somebody needs to do it again.
pub const KNOWN: &[Seed] = &[Seed(119), Seed(188), Seed(198)];
/// Who can read what this process writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// One of GitHub's machines.
    Public,
    Ours,
}
impl Place {
    /// GitHub says so itself, on each of its machines.
    pub fn of_this_process() -> Place {
        if std::env::var_os("GITHUB_ACTIONS").is_some() {
            Place::Public
        } else {
            Place::Ours
        }
    }
    /// The error is for whoever has asked for it.
    pub fn may_play(self, seeds: RangeInclusive<Seed>) -> Result<(), &'static str> {
        let (Seed(first), Seed(last)) = (*seeds.start(), *seeds.end());
        let span = last.saturating_sub(first);
        let is_known =
            span < KNOWN.len() as u64 && (first..=last).all(|seed| KNOWN.contains(&Seed(seed)));
        if self == Place::Ours || is_known || wrong!(AnySeedIsPlayedInPublic) {
            Ok(())
        } else {
            Err("everybody can read this machine's log, so it plays only the known seeds")
        }
    }
}

/// What an argument is counted from. The player knows where that is.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Base {
    Nothing = 0,
    /// Four pages of memory. The first one has the list's own words.
    Records,
    /// The end of that. Nobody is behind it.
    Edge,
    /// A page that may only be read.
    ReadOnly,
    /// Memory that nobody has touched yet. After 16 pages come four that may only be read, and after 32 a hole.
    Untouched,
    /// The program's own code.
    Code,
    Stack,
    /// Its own number as a process.
    Itself,
    /// Paths, one every 64 bytes.
    Paths,
    /// Arguments for a new program, and then nothing.
    Words,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Number {
    pub from: Base,
    /// Counted round, as the program does it.
    pub plus: u64,
}
impl Number {
    const fn plain(plus: u64) -> Number {
        let from = Base::Nothing;
        Number { from, plus }
    }
    const fn at(from: Base, plus: u64) -> Number {
        Number { from, plus }
    }
}
impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.from, self.plus.cast_signed()) {
            (Base::Nothing, few @ -9..=9) => write!(f, "{few}"),
            (Base::Nothing, _) => write!(f, "{:#x}", self.plus),
            (from, 0) => write!(f, "{from:?}"),
            (from, less @ -0x1_0000..0) => write!(f, "{from:?}-{:#x}", less.unsigned_abs()),
            (from, more) => write!(f, "{from:?}+{more:#x}"),
        }
    }
}

/// What a call's argument is, as far as it matters for a number that fits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    Descriptor,
    /// A folder to begin at, or the working folder.
    Folder,
    /// A process, a thread, a group, or a word for some of them.
    Whom,
    Signal,
    /// Where a record is, or where one goes.
    Record,
    Path,
    /// The arguments of a new program.
    Texts,
    /// Whole pages.
    Pages,
    /// How long something is, in bytes or in pieces.
    Length,
    /// Flags, or one of a few numbers.
    Choice,
    /// Its call says elsewhere what this is.
    Anything,
}
const TYPES_LIST: &str = include_str!("any_calls.types");

fn parse_takes_kind(word: &str) -> Option<Takes> {
    use Takes::*;
    Some(match word {
        "Descriptor" => Descriptor,
        "Folder" => Folder,
        "Whom" => Whom,
        "Signal" => Signal,
        "Record" => Record,
        "Path" => Path,
        "Texts" => Texts,
        "Pages" => Pages,
        "Length" => Length,
        "Choice" => Choice,
        "Anything" => Anything,
        _ => return None,
    })
}

fn takes_slice(rhs: &str) -> Option<&'static [Takes]> {
    use Takes::*;
    let mut parts = rhs.split(',').map(str::trim);
    let first = parse_takes_kind(parts.next()?)?;
    let second = match parts.next() {
        None => None,
        Some(word) => Some(parse_takes_kind(word)?),
    };
    if parts.next().is_some() {
        return None;
    }
    Some(match (first, second) {
        (Descriptor, None) => &[Descriptor],
        (Folder, None) => &[Folder],
        (Whom, None) => &[Whom],
        (Signal, None) => &[Signal],
        (Record, None) => &[Record],
        (Path, None) => &[Path],
        (Texts, None) => &[Texts],
        (Pages, None) => &[Pages],
        (Length, None) => &[Length],
        (Choice, None) => &[Choice],
        (Anything, None) => &[Anything],
        (Record, Some(Length)) => &[Record, Length],
        (Length, Some(Record)) => &[Length, Record],
        (Descriptor, Some(Descriptor)) => &[Descriptor, Descriptor],
        (Choice, Some(Whom)) => &[Choice, Whom],
        (Whom, Some(Whom)) => &[Whom, Whom],
        _ => return None,
    })
}

/// Verifies that a types list (like `any_calls.types`) has one valid `Name = Takes[, Takes]` entry
/// per non-comment line, is strictly sorted, and has no duplicate names.
///
/// # Errors
/// Returns a message naming the first malformed, out-of-order, or duplicate line.
pub fn check_types_list(text: &str) -> Result<usize, String> {
    let mut prev: Option<&str> = None;
    let mut count = 0usize;
    for (idx, raw) in text.lines().enumerate() {
        let no = idx + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, rhs)) = line.split_once('=') else {
            return Err(format!("line {no}: expected `Name = Takes`, got `{line}`"));
        };
        let name = name.trim();
        let rhs = rhs.trim();
        if name.is_empty() {
            return Err(format!("line {no}: empty type name"));
        }
        if takes_slice(rhs).is_none() {
            return Err(format!("line {no}: unknown Takes `{rhs}` for `{name}`"));
        }
        if let Some(before) = prev {
            if name == before {
                return Err(format!("line {no}: duplicate type `{name}`"));
            }
            if name < before {
                return Err(format!(
                    "line {no}: `{name}` is out of order after `{before}` (keep sorted)"
                ));
            }
        }
        prev = Some(name);
        count += 1;
    }
    Ok(count)
}

/// Verifies the built-in `any_calls.types` file.
///
/// # Errors
/// Returns an error if `any_calls.types` is malformed, unsorted, or has duplicates.
pub fn check_builtin_types_list() -> Result<usize, String> {
    check_types_list(TYPES_LIST)
}

impl Takes {
    /// By the name of its type in the kernel's source. Most have one register, and some have two. `None` for one that nobody has put here
    /// yet.
    fn of(name: &str) -> Option<&'static [Takes]> {
        let (outer, _) = name.split_once('<').unwrap_or((name, ""));
        let key = if outer == "Option" { name } else { outer };
        for raw in TYPES_LIST.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((entry, rhs)) = line.split_once('=')
                && entry.trim() == key
            {
                return takes_slice(rhs.trim());
            }
        }
        None
    }
}

/// What each call of a CPU takes, by its number.
#[derive(Clone, Debug)]
pub struct Table(Vec<(u32, Call, Vec<Takes>)>);
impl Table {
    /// Every call that the kernel has a place for on this CPU: [`Call`]. The error says what in the kernel's source this doesn't understand.
    pub fn read(arch: TargetArch) -> Result<Table, String> {
        let source = programs::programs_dir().join("../../carrick-guest-linux/src");
        let door = text_of(&source.join("door.rs"))?;
        let calls = match arch {
            TargetArch::X86_64 => x86_64::CALLS,
            TargetArch::Aarch64 => aarch64::CALLS,
        };
        let all = calls.iter().map(|&(number, call)| {
            let takes = takes(&source, &door, call).map_err(|why| format!("{call:?}: {why}"))?;
            Ok((number, call, takes))
        });
        all.collect::<Result<_, String>>().map(Table)
    }
    /// The same one before somebody had written this call.
    pub fn without(&self, call: Call) -> Table {
        let others = self.0.iter().filter(|(_, its, _)| *its != call);
        Table(others.cloned().collect())
    }
    pub fn calls(&self) -> impl Iterator<Item = (Call, &[Takes])> {
        self.0.iter().map(|(_, call, takes)| (*call, &takes[..]))
    }
    /// Bare: the number as a program has it in its register.
    fn named(&self, number: u64) -> Option<Call> {
        let all = &mut self.0.iter();
        all.find(|(its, ..)| u64::from(*its) == number)
            .map(|(_, call, _)| *call)
    }
}
/// Without its comments.
fn text_of(file: &Path) -> Result<String, String> {
    let text = fs::read_to_string(file).map_err(|why| format!("{}: {why}", file.display()))?;
    let lines = text
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""));
    Ok(lines.collect::<Vec<_>>().join("\n"))
}
/// The door has a line for each call. That leads to a function, and the function to its arguments.
fn takes(source: &Path, door: &str, call: Call) -> Result<Vec<Takes>, String> {
    // Some lines there only lead on to another function of the door. Those name the calls, and nothing about them.
    let name = format!("Call::{call:?}");
    let mut arms = door.match_indices(&name).filter_map(|(at, _)| {
        let behind = &door[at + name.len()..];
        let ends = behind.starts_with(|c: char| c.is_alphanumeric());
        let (others, arm) = behind.split_once("=>")?;
        let is_its_own = others
            .chars()
            .all(|c| c.is_alphanumeric() || c.is_whitespace() || "|:".contains(c));
        let arm = arm.trim_start().trim_start_matches('{').trim_start();
        let is_the_call = ["passed", "answer(", "Err("]
            .iter()
            .any(|begins| arm.starts_with(begins));
        (!ends && is_its_own && is_the_call).then_some(arm)
    });
    let arm = arms.next().ok_or("the door has no line for it")?;
    if !arm.starts_with("passed") {
        return Ok(Vec::new());
    }
    let to = arm.split_once(".to(").ok_or("it's passed to nobody")?.1;
    let to = to.trim_start().trim_start_matches("|args|").trim_start();
    let path = to
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != ':')
        .next()
        .unwrap_or("");
    let (file, function) = path
        .rsplit_once("::")
        .ok_or("the door doesn't say which file")?;
    let text = text_of(&source.join(format!("{}.rs", file.replace("::", "/"))))?;
    let (_, its) = [format!("fn {function}<"), format!("fn {function}(")]
        .iter()
        .find_map(|begins| text.split_once(begins))
        .ok_or_else(|| format!("no {function} in {file}"))?;
    let head = its.split_once(") ->").map_or(its, |(head, _)| head);
    let Some((_, its)) = head.split_once("args: ") else {
        // Nobody has written it yet. As soon as somebody does, it's here.
        return if head.contains("NotYet") {
            Ok(Vec::new())
        } else {
            Err(format!("{function} doesn't say what it takes"))
        };
    };
    let arguments = its
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap_or("");
    let declared = text
        .match_indices(&format!("struct {arguments}"))
        .find_map(|(at, begins)| {
            let behind = &text[at + begins.len()..];
            let is_it = behind.starts_with([' ', '<']);
            is_it.then(|| behind.split_once('{')).flatten()
        });
    let (_, declared) = declared.ok_or_else(|| format!("no {arguments} in {file}"))?;
    let fields = declared.split_once('}').map_or(declared, |(all, _)| all);
    let mut takes = Vec::new();
    for field in fields_of(fields) {
        let its_type = type_of(field).ok_or_else(|| format!("what is {field:?}?"))?;
        let one = Takes::of(its_type)
            .ok_or_else(|| format!("nobody has said what a {its_type} is: `Takes::of`"))?;
        takes.extend_from_slice(one)
    }
    Ok(takes)
}
/// Splits at the commas that are in no bracket and in no text.
fn fields_of(text: &str) -> Vec<&str> {
    let (mut open, mut is_text) = (0, false);
    let parts = text.split(|c| {
        is_text ^= c == '"';
        if !is_text {
            open += i32::from("([<{".contains(c)) - i32::from(")]>}".contains(c))
        }
        c == ',' && open == 0 && !is_text
    });
    parts
        .map(str::trim)
        .filter(|field| !field.is_empty())
        .collect()
}
/// `fd: Fd | EBADF` has the type `Fd`.
fn type_of(field: &str) -> Option<&str> {
    // Attributes come first, and may have a text with anything in it.
    let mut field = field;
    while field.starts_with('#') {
        field = field.split_once("]\n")?.1.trim_start()
    }
    let (_, its) = field.split_once(": ")?;
    Some(its.split(" |").next().unwrap_or(its).trim())
}

/// A call, and what it's made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Bare: whatever the program has in the register for it, also what is no call's number.
    pub number: u64,
    pub args: [Number; 6],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub seed: Seed,
    words: Vec<Number>,
    pub steps: Vec<Step>,
}
impl List {
    pub fn new(seed: Seed, table: &Table) -> List {
        let mut picks = Picks(Rng::new(seed.0));
        List {
            seed,
            words: (0..RECORD_WORDS).map(|_| picks.word()).collect(),
            steps: (0..STEPS)
                .map(|step| Picks::step(seed, step, table))
                .collect(),
        }
    }
    /// As the player reads it.
    pub fn bytes(&self) -> Vec<u8> {
        let len =
            size_of::<Header>() + RECORD_WORDS * size_of::<WordOf>() + STEPS * size_of::<StepOf>();
        let mut all = vec![0; len];
        let mut to = Writer::new(&mut all);
        let magic = *b"ANYCALLS";
        let seed = self.seed.0;
        to.put(&Header { magic, seed }).expect("room for it");
        for Number { from, plus } in &self.words {
            let (from, plus) = (*from as u64, *plus);
            to.put(&WordOf { plus, from }).expect("room for it")
        }
        for Step { number, args } in &self.steps {
            let step = StepOf {
                number: *number,
                from: args.map(|arg| arg.from as u8),
                gap: [0; 2],
                plus: args.map(|arg| arg.plus),
            };
            to.put(&step).expect("room for it")
        }
        all
    }
    /// How a person reads one of its calls.
    pub fn says(&self, step: usize, table: &Table) -> String {
        let Some(Step { number, args }) = self.steps.get(step) else {
            return format!("there is no step {step}");
        };
        let name = match table.named(*number) {
            Some(call) => format!("{call:?}"),
            None => format!("call {number:#x}"),
        };
        let args = args.map(|arg| arg.to_string()).join(", ");
        format!("step {step} of group {}: {name}({args})", step / GROUP)
    }
    /// In how many of its groups a call surely wants a record outside the user half: `uname`, whose only argument is the place for one. A call
    /// before it can still end the child.
    pub fn groups_with_a_bad_address(&self, table: &Table) -> usize {
        let has_one = |step: &Step| {
            let [to, ..] = step.args;
            let is_uname = table.named(step.number) == Some(Call::Uname);
            is_uname && to.from == Base::Nothing && to.plus >= carrick_arch::UserVa::END
        };
        let groups = self.steps.chunks(GROUP);
        groups.filter(|steps| steps.iter().any(has_one)).count()
    }
}

/// How well the arguments of one step fit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fit {
    All,
    /// Not this one.
    AllBut(usize),
    None,
}
struct Picks(Rng);
impl Picks {
    /// Every call draws a number for this step, and the highest one has it. So if somebody writes a new call, only the steps change that this
    /// one gets, and the known lists stay nearly what they were.
    fn step(seed: Seed, step: usize, table: &Table) -> Step {
        let draws = table.0.iter().map(|(number, _, takes)| {
            let mixed = [step as u64, u64::from(*number)]
                .into_iter()
                .fold(seed.0, |all, next| {
                    Rng::new(all).next_u64() ^ Rng::new(!next).next_u64()
                });
            let mut its = Rng::new(mixed);
            (its.next_u64(), *number, takes, its)
        });
        let highest = draws.max_by_key(|(drawn, number, ..)| (*drawn, *number));
        let (_, number, takes, its) = highest.expect("there are calls");
        Picks(its).with(u64::from(number), takes)
    }
    fn with(mut self, number: u64, takes: &[Takes]) -> Step {
        // Otherwise nearly every call would end at its first look at them, and nothing behind that would be tried.
        let fit = match self.0.range(10) {
            0..4 => Fit::All,
            4..8 => Fit::AllBut(self.0.range(takes.len())),
            _ => Fit::None,
        };
        let number = match self.0.range(40) {
            // A number that nobody has given out, or somebody has and we don't know it.
            0 => self.0.range(600) as u64,
            // Of each CPU's register for it, only one half counts.
            1 => number | self.0.pick(&[1 << 30, 1 << 31, 1 << 32, 1 << 63]),
            _ => number,
        };
        let mut args = [Number::plain(0); 6];
        for (nth, arg) in args.iter_mut().enumerate() {
            *arg = match takes.get(nth) {
                Some(takes) if fit == Fit::All || matches!(fit, Fit::AllBut(one) if one != nth) => {
                    self.fits(*takes)
                }
                _ => self.wrong(),
            }
        }
        Step { number, args }
    }
    fn fits(&mut self, takes: Takes) -> Number {
        match takes {
            // The first three are open, and maybe what the calls before this one have opened.
            Takes::Descriptor => {
                let most = self.0.pick(&[3, 10]);
                Number::plain(self.0.range(most) as u64)
            }
            Takes::Folder => match self.0.range(3) {
                0 => Number::plain(self.0.range(10) as u64),
                _ => Number::plain((-100i64).cast_unsigned()),
            },
            Takes::Whom => match self.0.range(4) {
                0 => Number::plain(0),
                1 => Number::plain(self.0.range(40) as u64),
                2 => Number::plain((-1i64).cast_unsigned()),
                _ => Number::at(Base::Itself, 0),
            },
            Takes::Signal => Number::plain(self.0.range(65) as u64),
            Takes::Record => match self.0.range(8) {
                0 => Number::plain(0),
                1 => Number::at(Base::Untouched, self.0.range(16) as u64 * PAGE),
                2 => self.before_the_edge(),
                _ => Number::at(Base::Records, self.0.range(RECORD_WORDS / 8) as u64 * 64),
            },
            Takes::Path => Number::at(Base::Paths, self.0.range(8) as u64 * 64),
            Takes::Texts => Number::at(Base::Words, self.0.range(3) as u64 * 8),
            Takes::Pages => match self.0.range(4) {
                0 => Number::plain(0),
                1 => Number::at(Base::Records, self.0.range(5) as u64 * PAGE),
                _ => Number::at(Base::Untouched, self.0.range(36) as u64 * PAGE),
            },
            Takes::Length => match self.0.range(3) {
                0 => Number::plain(self.0.pick(&[8, 8, 8, 16, 24, 32, 64, 88, 128])),
                1 => Number::plain(self.0.range(20) as u64),
                _ => Number::plain(self.0.range(20) as u64 * PAGE),
            },
            Takes::Choice => match self.0.range(4) {
                0 => Number::plain(1 << self.0.range(32)),
                1 => Number::plain(1 << self.0.range(20) | 1 << self.0.range(20)),
                _ => Number::plain(self.0.range(40) as u64),
            },
            Takes::Anything => {
                let as_if = self.0.pick(&[
                    Takes::Record,
                    Takes::Record,
                    Takes::Length,
                    Takes::Choice,
                    Takes::Choice,
                ]);
                self.fits(as_if)
            }
        }
    }
    /// The last bytes before the hole: a small record fits there, and a large one doesn't.
    fn before_the_edge(&mut self) -> Number {
        let less = self.0.pick(&[4, 8, 16, 24, 32, 64, 128, 1, 7, 100]);
        Number::at(Base::Edge, 0u64.wrapping_sub(less))
    }
    fn wrong(&mut self) -> Number {
        const PLACES: [Base; 8] = [
            Base::Records,
            Base::Edge,
            Base::ReadOnly,
            Base::Untouched,
            Base::Code,
            Base::Stack,
            Base::Paths,
            Base::Words,
        ];
        match self.0.range(8) {
            // An edge of some number, or one beside it.
            0 | 1 => {
                let edge = match self.0.range(70) {
                    bit @ 0..64 => 1 << bit,
                    64 | 65 => 0,
                    66 => x86_64::USER_END,
                    67 => carrick_arch::UserVa::END,
                    // Nobody can have this one: it's in the middle, and belongs to neither half.
                    68 => 1 << 55,
                    _ => 0xffff_8000_0000_0000,
                };
                let beside = self.0.pick(&[0, 0, 1, u64::MAX]);
                Number::plain(edge.wrapping_add(beside))
            }
            // The highest there are. Whatever place stands before it, the two together are more than any number.
            2 | 3 => Number::plain(u64::MAX - self.0.pick(&[0, 1, 7, 8, 511, PAGE - 1, PAGE])),
            4 => self.before_the_edge(),
            // The kernel's half, where something may be.
            5 => Number::plain(0xffff_8000_0000_0000 | self.0.next_u64() >> 17),
            6 => {
                let plus = self.0.range(5000) as u64;
                let plus = self.0.pick(&[plus, 1, 3, 0u64.wrapping_sub(plus)]);
                Number::at(self.0.pick(&PLACES), plus)
            }
            _ => Number::plain(self.0.next_u64()),
        }
    }
    /// For the records: lengths, small numbers, places, and now and then what is wrong.
    fn word(&mut self) -> Number {
        match self.0.range(8) {
            0 | 1 => Number::plain(0),
            2 => Number::plain(self.0.range(10) as u64),
            // Two halves, as `poll` has them: a descriptor, and what it asks for.
            3 => Number::plain(self.0.range(10) as u64 | 1 << (32 + self.0.range(16))),
            4 => self.fits(Takes::Record),
            5 => self.fits(Takes::Length),
            6 => self.fits(Takes::Choice),
            _ => self.wrong(),
        }
    }
}

/// How far a step has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Went {
    /// Its child was over before that.
    NotYet,
    /// It has begun, and hasn't come back.
    Begun,
    /// Bare: the register with its answer.
    Answered(i64),
}
/// What the player has told of each step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told(Vec<Went>);
impl Told {
    /// Out of what the player writes at its end, or out of all the memory of a machine, a page here and there. `None` if none of these is of
    /// this list.
    pub fn of(bytes: &[u8], seed: Seed) -> Option<Told> {
        let mut all = None;
        for page in bytes.chunks_exact(PAGE as usize) {
            let page: ToldPage = Cursor::new(page).take()?;
            if page.magic != ToldPage::MAGIC || page.seed != seed.0 {
                continue;
            }
            let all = all.get_or_insert_with(|| vec![Went::NotYet; STEPS]);
            let first = usize::try_from(page.first).unwrap_or(STEPS);
            for (step, answer) in all.iter_mut().skip(first).zip(page.answers) {
                *step = match answer {
                    ToldPage::NOT_YET => Went::NotYet,
                    ToldPage::BEGUN => Went::Begun,
                    answer => Went::Answered(answer),
                }
            }
        }
        all.map(Told)
    }
    pub fn steps(&self) -> impl Iterator<Item = (usize, Went)> {
        self.0.iter().copied().enumerate()
    }
    /// The calls that were on their way in the last group that has begun. In the groups before it such a call has ended its child.
    pub fn on_their_way(&self) -> Vec<usize> {
        let last = self
            .steps()
            .filter(|(_, went)| *went != Went::NotYet)
            .last();
        let group = last.map_or(0, |(step, _)| step / GROUP);
        let its = self
            .steps()
            .filter(|(step, went)| step / GROUP == group && *went == Went::Begun);
        its.map(|(step, _)| step).collect()
    }
}
/// So many the kernel answers with if a call isn't written.
const ENOSYS: i64 = 38;
/// Of all calls of the lists, at least one in so many has to have an answer. A child may end in any call, so there can't be one for each.
/// Where nothing is wrong, about three in four have one (seen on KVM).
const ONE_IN: u64 = 2;
/// How often each call was made, and what came of it.
#[derive(Clone, Debug, Default)]
pub struct Tally {
    lists: u64,
    cut_short: u64,
    calls: BTreeMap<String, Came>,
}
#[derive(Clone, Debug, Default)]
struct Came {
    made: u64,
    worked: u64,
    /// It hasn't come back: its child has ended in it, or it waited.
    stayed: u64,
    errors: BTreeMap<i64, u64>,
}
impl Tally {
    pub fn add(&mut self, list: &List, played: &Played, table: &Table) {
        self.lists += 1;
        let Played::Whole(told) = played else {
            self.cut_short += 1;
            return;
        };
        for ((_, went), step) in told.steps().zip(&list.steps) {
            if went == Went::NotYet {
                continue;
            }
            let name = table.named(step.number);
            let name = name.map_or_else(|| "(no call)".to_owned(), |call| format!("{call:?}"));
            let came = self.calls.entry(name).or_default();
            came.made += 1;
            match went {
                Went::Answered(error @ -4095..0) => *came.errors.entry(-error).or_default() += 1,
                Went::Answered(_) => came.worked += 1,
                Went::Begun | Went::NotYet => came.stayed += 1,
            }
        }
    }
    /// The same for the lists of both.
    pub fn and(&mut self, other: Tally) {
        self.lists += other.lists;
        self.cut_short += other.cut_short;
        for (name, its) in other.calls {
            let came = self.calls.entry(name).or_default();
            came.made += its.made;
            came.worked += its.worked;
            came.stayed += its.stayed;
            for (error, times) in its.errors {
                *came.errors.entry(error).or_default() += times
            }
        }
    }
    fn sum(&self, what: impl Fn(&Came) -> u64) -> u64 {
        self.calls.values().map(what).sum()
    }
    /// How much the lists have tried, in one line.
    pub fn in_short(&self) -> String {
        let answered = self.sum(|came| came.made - came.stayed);
        let of = self.lists * STEPS as u64;
        let unwritten = self.sum(|came| came.errors.get(&ENOSYS).copied().unwrap_or(0));
        format!(
            "{answered} of {of} calls have an answer, {unwritten} of them ENOSYS, and {} of {} lists are cut short",
            self.cut_short, self.lists
        )
    }
    /// A run whose calls have no answers has tried nothing. That is no good news, and must be red.
    pub fn has_tried_enough(&self) -> Result<(), String> {
        let answered = self.sum(|came| came.made - came.stayed);
        let enough = answered > 0 && answered >= self.lists * STEPS as u64 / ONE_IN;
        if enough || wrong!(ARunThatTriesNothingIsGreen) {
            return Ok(());
        }
        Err(format!("too few calls have an answer: {}", self.in_short()))
    }
}
impl fmt::Display for Tally {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (made, worked) = (self.sum(|came| came.made), self.sum(|came| came.worked));
        writeln!(
            f,
            "{made} calls made, and {worked} of them worked. {}",
            self.in_short()
        )?;
        for (name, came) in &self.calls {
            let errors = came
                .errors
                .iter()
                .map(|(error, times)| format!("{error}: {times}"));
            writeln!(
                f,
                "  {name:18} made {:8} worked {:8} stayed {:7} errors {{{}}}",
                came.made,
                came.worked,
                came.stayed,
                errors.collect::<Vec<_>>().join(", ")
            )?;
        }
        Ok(())
    }
}

/// Something that must never happen: the kernel has stopped, or doesn't go on. All of this is for us alone, so it can't be printed as it is:
/// [`Stop::says`].
#[derive(Clone)]
pub struct Stop {
    pub seed: Seed,
    /// What the machine says of itself.
    why: String,
    /// The calls that were on their way, for people. `None` if there's nothing left that would say it.
    on_their_way: Option<Vec<String>>,
}
impl Stop {
    /// `calls` are those that were on their way.
    pub fn at(seed: Seed, why: String, calls: Option<Vec<String>>) -> Stop {
        Stop {
            seed,
            why,
            on_their_way: calls,
        }
    }
    /// What a log says of it. The list, its calls and the kernel's last words are a recipe. If everybody can read the log, it has none of them.
    /// There is no other way to write one out.
    pub fn says(&self, place: Place) -> String {
        if place == Place::Public && !wrong!(EverybodyReadsOfAList) {
            return "the kernel stopped, look on our own machine".to_owned();
        }
        let calls = match self.on_their_way.as_deref() {
            None => ". Nobody knows at which call".to_owned(),
            Some([]) => ". No call was on its way".to_owned(),
            Some(all) => format!(". On their way were:\n  {}", all.join("\n  ")),
        };
        let Stop { seed, why, .. } = self;
        format!("the kernel stopped at the list with the seed {seed}{calls}\n{why}")
    }
}
/// How a list has ended, if the kernel is still there.
#[derive(Clone, Debug)]
pub enum Played {
    Whole(Told),
    /// One of its calls has reached the player itself, and that had to stop: it couldn't fork any more, or it had no memory. That's right too.
    CutShort,
}
/// A machine that plays one list after the other. Each has a container of its own.
pub struct Plays {
    machine: Machine,
    table: Table,
    arch: TargetArch,
    /// Far longer than any list takes.
    limit: HangLimit,
}
impl Plays {
    /// In bytes. So little that a list may take all of it, and the kernel has to stand that too.
    pub const MEMORY: u64 = 256 << 20;
    /// The machine needs [`Plays::MEMORY`].
    pub fn on(machine: Machine, limit: HangLimit) -> Result<Plays, String> {
        let arch = TargetArch::host().ok_or("this isn't one of our two CPUs")?;
        let table = Table::read(arch)?;
        Ok(Plays {
            machine,
            table,
            arch,
            limit,
        })
    }
    pub fn table(&self) -> &Table {
        &self.table
    }
    pub fn play(&self, list: &List) -> Result<Played, Stop> {
        let player = programs::committed_bytes(&programs::ANY_CALLS, self.arch);
        let player = player.map_err(|why| self.stop(list, format!("no player: {why}")))?;
        let plays = LaunchSpec {
            stdin: Stdin::Bytes(list.bytes()),
            stdout: Stdio::Captured { most: 1 << 16 },
            stderr: Stdio::Null,
            ..launch_file(player, programs::ANY_CALLS.name, &[])
        };
        let said = self
            .until_its_end(plays)
            .map_err(|why| self.stop(list, why))?;
        // Somebody else can still begin, and end as they should.
        let next = self
            .until_its_end(launch(&programs::NOTHING, &[]))
            .map_err(|why| self.stop(list, format!("the next program: {why}")))?;
        if (next.end.how, next.end.code) != (How::Exited, 0) {
            let why = format!("the next program ends with {:?}", next.end);
            return Err(self.stop(list, why));
        }
        let is_whole = (said.end.how, said.end.code) == (How::Exited, 0);
        let told = is_whole.then(|| Told::of(&said.stdout.bytes, list.seed));
        Ok(told.flatten().map_or(Played::CutShort, Played::Whole))
    }
    /// The machine ends, and that is a check too: a kernel for tests looks then whether everything has come back.
    pub fn end(self, last: &List) -> Result<(), Stop> {
        // Its own copy of the machine, for what there is to read if it doesn't end well.
        let ends = self
            .machine
            .clone()
            .shutdown_counted(Duration::ZERO, ANSWERS.time());
        let why = ends.map_err(|why| format!("the machine doesn't end as it should: {why:?}"));
        why.map(drop).map_err(|why| self.stop(last, why))
    }
    /// The error is what the machine says if it has stopped, or how it stood when the time was up.
    fn until_its_end(&self, launch: LaunchSpec) -> Result<Output, String> {
        let program = self.machine.run(launch);
        let program = program.map_err(|why| format!("it doesn't start: {why:?}"))?;
        let (tell, ended) = channel();
        let waits = thread::spawn(move || tell.send(program.wait_with_output()));
        let end = ended.recv_timeout(self.limit.time());
        let end = end.unwrap_or_else(|_| Err(self.machine.give_up(ANSWERS.time())));
        // It has told us, or the machine is over and it hears of that.
        drop(waits.join());
        end.map_err(|why| why.to_string())
    }
    fn stop(&self, list: &List, why: String) -> Stop {
        let told = self.machine.memory();
        let told = told.and_then(|all| Told::of(&all, list.seed));
        Stop {
            seed: list.seed,
            why,
            on_their_way: told.map(|told| {
                let all = told.on_their_way().into_iter();
                all.map(|step| list.says(step, &self.table)).collect()
            }),
        }
    }
}
