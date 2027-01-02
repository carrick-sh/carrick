//! How deep the calls of a kernel go: what all frames on a way from one function to another add up to.
//!
//! One frame that grows is seldom too large by itself. On 2026-12-31 the one that makes a new object grew by 208 bytes. No line there had
//! changed: the compiler had decided anew. But it lies at the end of a fork's calls. So a thread was 10,384 bytes deep on a Mac, where a
//! test is red at 10,240, and it met that place only now and then (#6012). This adds the frames up without a run, so the change itself is
//! red, and each time.
//!
//! It follows the calls that the code names, and on arm64 also those [through a pointer](crate::pointers). An interrupt isn't among them.
//! If functions call each other in a circle, it goes round no more than once. So a thread can be deeper than this says.
//!
//! **A pointer may lead to too many.** A call to a tree may reach each of them. One to a closure may reach any that a function above it has
//! made, for the same place in its table. No function counts twice on one way. Whoever lets go of an object's last `Ref` calls a pointer too, and
//! where that one leads is known: `BURIES`.
//!
//! **What it leaves out:** a function that lies in a struct of ours, such as those of the scheduler that the rest of the kernel calls. What these have
//! on the stack is in no sum.
use crate::{
    Build, Cpu, Sections,
    pointers::{self, Contents, Table, Through, Whose},
};
use carrick_elf::{Elf, Machine};
use carrick_wire::{Cursor, index, wrong};
use iced_x86::{Decoder, DecoderOptions};
use std::{
    collections::{BTreeMap, BTreeSet},
    iter,
    rc::Rc,
};

/// The ways that have a limit. Each was too deep once.
pub const WAYS: [Way; 3] = [A_FORK, A_PLACE, ANY_CALL];
/// A fork, from where its call makes a process down to whatever asks for memory. Most of the tests have a program that forks. If there is no
/// memory, whoever asks there goes about 3 KiB deeper.
///
/// On a Mac a thread was 10,384 bytes deep when this had 6,688 with the planted mistakes (#6012).
pub const A_FORK: Way = Way {
    what: "a fork",
    from: "carrick_guest_linux::process::makes_one",
    until: "somebody asks for memory",
    to: ASKS_FOR_MEMORY,
    ships: Most {
        x86_64: 5_120,
        arm64: 5_120,
    },
    with_mistakes: Most {
        x86_64: 6_144,
        arm64: 6_144,
    },
};
/// A personality gets its place as a kernel begins, down to whatever asks for memory. It can have more than 4 KiB by itself. So it isn't on the
/// stack once more while somebody looks for its place.
///
/// This had 1,920 bytes in the kernel of our tests, where Linux is the largest. In another one, with a larger personality, CPU 0 had used
/// 12,344 bytes of its stack by then, and each machine stops above 12,288 (STACK).
pub const A_PLACE: Way = Way {
    what: "a personality's place",
    from: "carrick_kernel::role::Kinds<S>::keep",
    until: "somebody asks for memory",
    to: ASKS_FOR_MEMORY,
    ships: Most {
        x86_64: 1_024,
        arm64: 1_024,
    },
    with_mistakes: Most {
        x86_64: 1_024,
        arm64: 1_024,
    },
};
/// The deepest of all calls, down to whatever gives its CPU away: an execve, a fork, names, links, an open, a write, a mount and the rest.
/// Nearly each may wait: for a file, for a turn, or for memory.
///
/// A test is red if a thread ever has 10,240 bytes on its stack. These frames don't have all of it. There are about 950 more below them,
/// and the program's vector registers on top, which are 1,040 on x86-64 and 560 on arm64. On x86-64 each call adds 8 more.
pub const ANY_CALL: Way = Way {
    what: "the deepest call",
    // Each call of a program comes through this one. It's in the table of a thread's role, so the compiler never puts it into its caller.
    from: "<carrick_guest_linux::linux::LinuxThread<S> as carrick_kernel::role::ThreadRole<S>>::syscall",
    until: "it gives its CPU away",
    to: &["carrick_kernel::sched::step_aside"],
    ships: Most {
        x86_64: 7_424,
        arm64: 8_192,
    },
    with_mistakes: Most {
        x86_64: 8_320,
        arm64: 9_088,
    },
};
/// Here the kernel stops, and nothing that it does then comes back to a program.
const STOPS: &[&str] = &[
    "carrick_wire::stop::",
    "carrick_kernel::panic::",
    "carrick_kernel::kernel_file::file::Record::panicked",
];
/// Whose table is a thread's or a process's. It's made with one, and whoever makes it lends it to nobody: the scheduler calls it, from its
/// own place on the stack.
const A_ROLE: &str = " as carrick_kernel::role::";
/// Whose table is a tree's.
const A_TREE: &str = " as carrick_files::tree::Tree<";
/// What a pool does with an object whose last `Ref` has gone. Each pool has the same one.
const BURIES: &str = "carrick_mem::ref_::bury";
/// Who asks a pool for an object's memory, through a pointer, and where that one leads. Each pool has the same one.
const ASKS_A_POOL: &str = "carrick_mem::ref_::Common::piece";
const A_POOL_TAKES: &str = "carrick_mem::ref_::takes";
/// A tree that has others below it, and is never below one itself.
const OVER_OTHERS: &str = "carrick_files::layer::";
/// So many ways are kept from each function on, the deepest first. The deepest one may have a function twice, with what is above it.
const WAYS_KEPT: usize = 6;
const ASKS_FOR_MEMORY: &[&str] = &[
    "carrick_mem::ref_::Ref<T>::made",
    "carrick_mem::heap::Heap<S>::take",
    "carrick_mem::frames::Frames<S>::take",
];
/// From the function with this name to any whose name begins like one of these, and that one is a part of it.
#[derive(Clone, Copy)]
pub struct Way {
    /// For whoever reads the lint.
    pub what: &'static str,
    pub from: &'static str,
    /// Where it ends, for whoever reads the lint.
    pub until: &'static str,
    pub to: &'static [&'static str],
    /// So many bytes may all its frames have together in the kernel that ships.
    ships: Most,
    /// The same in the kernel with the planted mistakes.
    with_mistakes: Most,
}
/// Bare: counts of bytes.
#[derive(Clone, Copy)]
struct Most {
    x86_64: u64,
    arm64: u64,
}
impl Way {
    pub fn most(self, how: Build, cpu: Cpu) -> u64 {
        let most = match how {
            Build::Ships => self.ships,
            Build::WithMistakes => self.with_mistakes,
        };
        match cpu.machine {
            Machine::AARCH64 => most.arm64,
            _ => most.x86_64,
        }
    }
}
/// The deepest one.
#[derive(Debug, PartialEq, Eq)]
pub struct Depth {
    /// Bare: a count of bytes.
    pub bytes: u64,
    /// Each function on it, with what it takes for itself.
    pub steps: Vec<(u64, String)>,
}
/// What calls what in a kernel.
#[derive(Default)]
pub struct Calls {
    /// By its address.
    all: BTreeMap<u64, Function>,
    /// The tables behind a `dyn`, by their address.
    tables: BTreeMap<u64, Table>,
    trees: Vec<Tree>,
    /// Who [buries](BURIES) an object.
    buries: Vec<u64>,
}
struct Function {
    name: String,
    frame: u64,
    calls: BTreeSet<Called>,
    through: BTreeSet<Through>,
    /// The tables that it knows.
    makes: BTreeSet<u64>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Called {
    at: u64,
    /// It's the last thing that the caller does, and the caller's frame has gone by then.
    instead: bool,
}
struct Tree {
    table: u64,
    is_over_others: bool,
}

impl Calls {
    pub fn of(file: &[u8], cpu: Cpu) -> Result<Calls, String> {
        let elf = Elf::parse(file, cpu.machine).map_err(|why| format!("no kernel: {why:?}"))?;
        let sections = Sections::of(file, &elf).ok_or("its sections aren't all there")?;
        let sizes = sections.sizes().ok_or("its list of sizes is cut off")?;
        let codes = sections.codes().ok_or("its functions have no code")?;
        let contents = Contents::new(sections.data().ok_or("its data isn't all there")?);
        let named = match cpu.machine {
            Machine::X86_64 => x86_64,
            Machine::AARCH64 => aarch64,
            _ => return Err(format!("nobody knows the calls of {}", cpu.name)),
        };
        let follows = cpu.machine == Machine::AARCH64;
        let mut calls = Calls::default();
        if follows {
            calls.tables = contents.tables(|at| codes.contains_key(&at));
            calls.tables.retain(|_, table| {
                let mut its = table.places.iter().filter_map(|at| codes.get(at));
                !its.any(|(name, _)| name.contains(A_ROLE))
            });
        }
        for (&at, (name, code)) in &codes {
            let mut named = named(at, code)
                .ok_or_else(|| format!("{name} has something in it that is no instruction"))?;
            let mut by_pointer = pointers::Pointers::default();
            if follows {
                by_pointer = pointers::in_arm64(at, code, &contents);
            }
            let fixed = by_pointer.calls.into_iter();
            named.extend(fixed.map(|(at, instead)| Called { at, instead }));
            let is_one = |call: &Called| call.at != at && codes.contains_key(&call.at);
            let function = Function {
                name: name.clone(),
                frame: sizes.get(&at).copied().unwrap_or(0),
                calls: named.into_iter().filter(is_one).collect(),
                through: by_pointer.through,
                makes: by_pointer.makes,
            };
            calls.all.insert(at, function);
        }
        calls.knows_trees();
        calls.knows_pools()?;
        let buries = calls.all.iter().filter(|(_, its)| its.name == BURIES);
        calls.buries = buries.map(|(&at, _)| at).collect();
        let mut through = calls.all.values().flat_map(|its| &its.through);
        if calls.buries.is_empty() && through.any(|call| call.whose == Whose::APool) {
            return Err(format!("objects end, and nothing is called {BURIES}"));
        }
        Ok(calls)
    }
    /// Nothing in the code of whoever asks a pool says where its pointer leads, on neither CPU.
    fn knows_pools(&mut self) -> Result<(), String> {
        let named = |name| {
            let found = self.all.iter().find(|(_, its)| its.name == name);
            found.map(|(&at, _)| at)
        };
        let (Some(asks), Some(takes)) = (named(ASKS_A_POOL), named(A_POOL_TAKES)) else {
            return Err(format!("nothing is called {ASKS_A_POOL} or {A_POOL_TAKES}"));
        };
        if let Some(asks) = self.all.get_mut(&asks)
            && !wrong!(APoolHasItsMemory)
        {
            asks.through.clear();
            asks.calls.insert(Called {
                at: takes,
                instead: false,
            });
        }
        Ok(())
    }
    fn knows_trees(&mut self) {
        let names = |table: &Table, part: &str| {
            let mut its = table.places.iter().filter_map(|at| self.all.get(at));
            its.any(|function| function.name.contains(part))
        };
        let trees = self.tables.iter().filter(|(_, its)| names(its, A_TREE));
        let trees = trees.map(|(&table, its)| Tree {
            table,
            is_over_others: names(its, OVER_OTHERS),
        });
        self.trees = trees.collect()
    }
    /// An error if the kernel has no such function, or if no way leads there. Then the compiler may have put it into its caller, and somebody
    /// has to say where the way begins now.
    pub fn deepest(&self, way: Way) -> Result<Depth, String> {
        let mut looks = Looks {
            calls: self,
            to: way.to,
            known: BTreeMap::new(),
            on_it: Vec::new(),
        };
        let begins = self.all.iter().filter(|(_, its)| its.name == way.from);
        let ways = begins.filter_map(|(&at, _)| {
            let ends = looks.from(Step { at, below: false });
            ends.get(&End::There)?.first().cloned()
        });
        let deepest = ways
            .max_by_key(|way| way.bytes)
            .ok_or_else(|| format!("no calls lead from {} to {}", way.from, way.to.join(" or ")))?;
        let steps = deepest.steps.iter().rev().filter_map(|&(bytes, at)| {
            let function = self.all.get(&at.at)?;
            Some((bytes, function.name.clone()))
        });
        Ok(Depth {
            bytes: deepest.bytes,
            steps: steps.collect(),
        })
    }
}
/// A function, and whether some tree that is over others has called it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Step {
    at: u64,
    below: bool,
}
/// How far a way is known.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    There,
    /// To a call through a pointer, and this is the place in its table. Somebody above made the closure.
    AClosure(usize),
}
#[derive(Clone, PartialEq, Eq)]
struct Deep {
    bytes: u64,
    /// Each function with what it has on the stack, the last one first.
    steps: Vec<(u64, Step)>,
}
impl Deep {
    fn has(&self, at: Step) -> bool {
        self.steps.iter().any(|(_, its)| *its == at)
    }
    /// The same, called by this one.
    fn by(&self, frame: u64, at: Step) -> Deep {
        let mut steps = self.steps.clone();
        steps.push((frame, at));
        let bytes = self.bytes + frame;
        Deep { bytes, steps }
    }
}
/// The deepest ways from a function on, to each end.
type Ends = BTreeMap<End, Vec<Deep>>;
struct Looks<'a> {
    calls: &'a Calls,
    to: &'a [&'a str],
    known: BTreeMap<Step, Rc<Ends>>,
    on_it: Vec<Step>,
}
impl Looks<'_> {
    fn from(&mut self, step: Step) -> Rc<Ends> {
        if let Some(known) = self.known.get(&step) {
            return known.clone();
        }
        let mut ends = Ends::new();
        let calls = self.calls;
        let Some(function) = calls.all.get(&step.at) else {
            return Rc::new(ends);
        };
        let itself = Deep {
            bytes: function.frame,
            steps: vec![(function.frame, step)],
        };
        if self.to.iter().any(|to| function.name.starts_with(to)) {
            ends.insert(End::There, vec![itself]);
        } else if !STOPS.iter().any(|stops| function.name.starts_with(stops)) {
            self.on_it.push(step);
            for call in &function.calls {
                let next = Step {
                    at: call.at,
                    ..step
                };
                self.calls_one(&mut ends, (step, function), (next, call.instead))
            }
            for &call in &function.through {
                self.calls_through(&mut ends, (step, function), call)
            }
            for table in &function.makes {
                if let Some(table) = calls.tables.get(table) {
                    self.makes_one(&mut ends, step, table)
                }
            }
            self.on_it.pop();
        }
        let ends = Rc::new(ends);
        self.known.insert(step, ends.clone());
        ends
    }
    fn calls_one(
        &mut self,
        ends: &mut Ends,
        (at, function): (Step, &Function),
        (next, instead): (Step, bool),
    ) {
        if self.on_it.contains(&next) {
            return;
        }
        let goes = instead || wrong!(OnlyTheLastFrameCounts);
        let frame = if goes { 0 } else { function.frame };
        for (&end, ways) in &*self.from(next) {
            for way in ways.iter().filter(|way| !way.has(at)) {
                keep(ends, end, way.by(frame, at))
            }
        }
    }
    fn calls_through(
        &mut self,
        ends: &mut Ends,
        (step, function): (Step, &Function),
        call: Through,
    ) {
        if wrong!(NobodyFollowsAPointer) {
            return;
        }
        if call.whose == Whose::APool && !wrong!(ALastRefGoesAnywhere) {
            let calls = self.calls;
            for &at in &calls.buries {
                let next = Step { at, ..step };
                self.calls_one(ends, (step, function), (next, call.instead))
            }
            return;
        }
        // Which struct it is, the code doesn't say, and none of ours is a closure's table. So nobody follows it.
        if call.whose == Whose::AStruct {
            return;
        }
        if call.whose != Whose::ARef {
            let bytes = if call.instead { 0 } else { function.frame };
            let steps = vec![(bytes, step)];
            return keep(ends, End::AClosure(call.place), Deep { bytes, steps });
        }
        for tree in &self.calls.trees {
            let table = self.calls.tables.get(&tree.table);
            let at = table.and_then(|table| table.places.get(call.place));
            if let Some(&at) = at.filter(|_| !(step.below && tree.is_over_others)) {
                let below = step.below || tree.is_over_others;
                let next = Step { at, below };
                self.calls_one(ends, (step, function), (next, call.instead))
            }
        }
    }
    /// Whoever it calls may get this closure, and call it from deeper down.
    fn makes_one(&mut self, ends: &mut Ends, step: Step, table: &Table) {
        let open = ends.iter().filter_map(|(end, ways)| match *end {
            End::AClosure(place) => Some((place, ways.clone())),
            End::There => None,
        });
        for (place, above) in open.collect::<Vec<_>>() {
            let Some(&at) = table.places.get(place).filter(|at| **at != 0) else {
                continue;
            };
            let next = Step { at, ..step };
            if self.on_it.contains(&next) {
                continue;
            }
            let below = self.from(next);
            // Nobody lends a closure to itself.
            let above = above.iter().filter(|above| above.steps.len() > 1);
            for above in above {
                for (&end, below) in &*below {
                    let mut below = below.iter();
                    let apart = below.find(|way| !way.steps.iter().any(|(_, at)| above.has(*at)));
                    if let Some(way) = apart {
                        let steps = way.steps.iter().chain(&above.steps).copied().collect();
                        let bytes = way.bytes + above.bytes;
                        keep(ends, end, Deep { bytes, steps })
                    }
                }
            }
        }
    }
}
fn keep(ends: &mut Ends, end: End, way: Deep) {
    let ways = ends.entry(end).or_default();
    if ways.contains(&way) {
        return;
    }
    let at = ways.partition_point(|other| other.bytes >= way.bytes);
    ways.insert(at, way);
    ways.truncate(WAYS_KEPT)
}
/// `bl` and `b`: Arm DDI 0487, C6.2. Each instruction is a word, and the place is in words from there, in 26 bits with a sign.
fn aarch64(at: u64, code: &[u8]) -> Option<Vec<Called>> {
    let mut left = Cursor::new(code);
    let words = iter::from_fn(|| left.take::<u32>());
    let calls = words.enumerate().filter_map(|(n, word)| {
        let instead = match word >> 26 {
            0b100101 => false,
            0b000101 => true,
            _ => return None,
        };
        let far = (word << 6).cast_signed() >> 4;
        let here = at.wrapping_add(n as u64 * 4);
        let at = here.wrapping_add_signed(far.into());
        Some(Called { at, instead })
    });
    Some(calls.collect())
}
/// `call`, `jmp`, and a jump that only some take. `None` if something in there is no instruction.
fn x86_64(at: u64, code: &[u8]) -> Option<Vec<Called>> {
    let mut decoder = Decoder::with_ip(64, code, at, DecoderOptions::NONE);
    let mut calls = Vec::new();
    while decoder.can_decode() {
        let (from, here) = (decoder.position(), decoder.ip());
        let one = decoder.decode();
        let instead = one.is_jmp_short_or_near() || one.is_jcc_short_or_near();
        if one.is_call_near() || instead {
            let at = one.near_branch_target();
            calls.push(Called { at, instead })
        }
        if wrong!(AnInstructionBeginsAnywhere) {
            decoder.set_position(from + 1).ok()?;
            decoder.set_ip(here + 1)
        } else if one.is_invalid() {
            return None;
        }
    }
    Some(calls)
}
impl<'a> Sections<'a> {
    /// Each function with its name and its code, by its address.
    fn codes(&self) -> Option<BTreeMap<u64, (String, &'a [u8])>> {
        let functions = self.functions()?;
        let each = functions.into_iter().map(|(name, symbol)| {
            let section = self.all.get(usize::from(symbol.section))?;
            let from = symbol.address.0.checked_sub(section.address.0)?;
            let all = self.contents(section)?.rest();
            let code = all.get(index(from)..index(from.checked_add(symbol.len)?))?;
            Some((symbol.address.0, (name, code)))
        });
        each.collect()
    }
    /// What is there before the kernel begins, without its code: from where, and the bytes.
    fn data(&self) -> Option<Vec<(u64, &'a [u8])>> {
        let named = [".rodata", ".data"].into_iter();
        let each = named.filter_map(|name| self.named(name));
        let each = each.map(|section| Some((section.address.0, self.contents(section)?.rest())));
        each.collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pointers::FIRST_FUNCTION;

    const NONE: Most = Most {
        x86_64: 0,
        arm64: 0,
    };
    const WAY: Way = Way {
        what: "one",
        from: "a",
        until: "it is there",
        to: &["end"],
        ships: NONE,
        with_mistakes: NONE,
    };
    /// Each with its frame, and whom it calls. Its address is its place here.
    fn calls(all: &[(&str, u64, &[u64])]) -> Calls {
        let all = all.iter().enumerate().map(|(at, &(name, frame, calls))| {
            let calls = calls.iter().map(|&at| Called { at, instead: false });
            let function = Function {
                name: name.into(),
                frame,
                calls: calls.collect(),
                through: BTreeSet::new(),
                makes: BTreeSet::new(),
            };
            (at as u64, function)
        });
        Calls {
            all: all.collect(),
            ..Calls::default()
        }
    }
    fn names(depth: &Depth) -> Vec<&str> {
        depth.steps.iter().map(|(_, name)| name.as_str()).collect()
    }
    #[test]
    fn all_frames_on_the_deepest_way_count() {
        // Two ways lead there, and `b` is deeper without leading there. `c` and `a` call each other.
        let all = calls(&[
            ("a", 10, &[1, 2, 3]),
            ("b", 1_000, &[]),
            ("c", 20, &[0, 4]),
            ("d", 5, &[4]),
            ("end::x", 7, &[1]),
        ]);
        let steps = [(10, "a"), (20, "c"), (7, "end::x")];
        let depth = Depth {
            bytes: 37,
            steps: steps.map(|(bytes, name)| (bytes, name.into())).into(),
        };
        assert_eq!(all.deepest(WAY), Ok(depth), "all of its frames");
        let why = calls(&[("a", 10, &[]), ("end", 7, &[])]).deepest(WAY);
        assert_eq!(why, Err("no calls lead from a to end".into()));
    }
    #[test]
    fn a_pointer_leads_to_each_tree_and_to_what_somebody_above_made() {
        const LAYER: &str =
            "<carrick_files::layer::Layer<S> as carrick_files::tree::Tree<S>>::list";
        const MEMORY: &str =
            "<carrick_files::memory::Memory<S> as carrick_files::tree::Tree<S>>::list";
        // `a` has a closure and calls `node`. That asks any tree, and the layer asks the one below it with the same call. A tree gives what it
        // has to the closure.
        let mut all = calls(&[
            ("a", 10, &[1]),
            ("node", 20, &[]),
            (LAYER, 300, &[1]),
            (MEMORY, 50, &[]),
            ("a::closure", 5, &[6]),
            ("other::closure", 5_000, &[6]),
            ("end", 7, &[]),
        ]);
        let place = FIRST_FUNCTION;
        let through = |whose| Through {
            place,
            whose,
            instead: false,
        };
        let gets =
            |all: &mut Calls, at: u64| all.all.get_mut(&at).expect("it's there").makes.clone();
        assert!(gets(&mut all, 0).is_empty());
        for (at, table) in [(2, 0x20), (3, 0x30), (4, 0x40), (5, 0x50)] {
            let mut places = vec![0; FIRST_FUNCTION];
            places.push(at);
            all.tables.insert(table, Table { places });
        }
        all.knows_trees();
        for (at, whose) in [(1, Whose::ARef), (3, Whose::Lent)] {
            let its = all.all.get_mut(&at).expect("it's there");
            its.through.insert(through(whose));
        }
        all.all.get_mut(&0).expect("it's there").makes.insert(0x40);
        let depth = all.deepest(WAY).expect("a way through a pointer");
        // The layer is over the other tree once, and never over itself.
        assert_eq!(
            names(&depth),
            ["a", "node", LAYER, "node", MEMORY, "a::closure", "end"],
            "through a pointer"
        );
        assert_eq!(depth.bytes, 10 + 20 + 300 + 20 + 50 + 5 + 7);
    }
    #[test]
    fn a_last_ref_leads_to_no_closure() {
        // `a` lends a closure to `b`. That only lets go of an object, and then it goes on to the end.
        let mut all = calls(&[
            ("a", 10, &[1]),
            ("b", 20, &[4]),
            ("a::closure", 5_000, &[4]),
            (BURIES, 3, &[]),
            ("end", 7, &[]),
        ]);
        let mut places = vec![0; FIRST_FUNCTION];
        places.push(2);
        all.tables.insert(0x20, Table { places });
        all.buries.push(3);
        all.all.get_mut(&0).expect("it's there").makes.insert(0x20);
        let call = Through {
            place: FIRST_FUNCTION,
            whose: Whose::APool,
            instead: false,
        };
        let b = all.all.get_mut(&1).expect("it's there");
        b.through.insert(call);
        let depth = all.deepest(WAY).expect("a way to the end");
        assert_eq!(names(&depth), ["a", "b", "end"], "it only buries");
        // And what burying itself needs counts.
        let end = Called {
            at: 4,
            instead: false,
        };
        all.all.get_mut(&3).expect("it's there").calls.insert(end);
        let depth = all.deepest(WAY).expect("a way to the end");
        assert_eq!(names(&depth), ["a", "b", BURIES, "end"]);
    }
    #[test]
    fn a_new_object_asks_for_memory() {
        let mut all = calls(&[
            ("a", 10, &[1]),
            (ASKS_A_POOL, 20, &[]),
            (A_POOL_TAKES, 30, &[3]),
            ("end", 7, &[]),
        ]);
        assert_eq!(all.knows_pools(), Ok(()));
        let depth = all.deepest(WAY);
        let bytes = depth.map(|depth| depth.bytes);
        assert_eq!(bytes, Ok(10 + 20 + 30 + 7), "a pool asks the heap");
        assert!(calls(&[("a", 10, &[])]).knows_pools().is_err());
    }
    #[test]
    fn calls_are_read_from_the_code() {
        // nop; bl .+8; b .-8; ret
        let words = [0xd503_201f_u32, 0x9400_0002, 0x17ff_fffe, 0xd65f_03c0];
        let code: Vec<_> = words
            .iter()
            .flat_map(carrick_wire::bytes_of)
            .copied()
            .collect();
        let arm = found(aarch64(0x1000, &code));
        assert_eq!(arm, [(0x100c, false), (0x1000, true)]);
        // nop; call .+16; jmp .-1
        let code = [0x90, 0xe8, 11, 0, 0, 0, 0xe9, 0xfa, 0xff, 0xff, 0xff];
        let x86 = found(x86_64(0x1000, &code));
        assert_eq!(x86, [(0x1011, false), (0x1005, true)])
    }
    /// From a kernel whose sum had a wait in it that isn't there, below a spinlock (#6012).
    #[test]
    fn a_call_is_an_instruction() {
        // mov ecx, ebp; mov r8d, 1; je .+16
        let code = [0x89, 0xe9, 0x41, 0xb8, 1, 0, 0, 0, 0x0f, 0x84, 10, 0, 0, 0];
        let calls = found(x86_64(0x1000, &code));
        assert_eq!(calls, [(0x1018, true)], "no jump before the last one");
        assert!(x86_64(0x1000, &code[..7]).is_none(), "half an instruction");
    }
    fn found(all: Option<Vec<Called>>) -> Vec<(u64, bool)> {
        let all = all.expect("these are instructions");
        all.iter().map(|call| (call.at, call.instead)).collect()
    }
}
