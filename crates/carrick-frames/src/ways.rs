//! How deep the calls of a kernel go: what all frames on a way from one function to another add up to.
//!
//! One frame that grows is seldom too large by itself. On 2026-12-31 the one that makes a new object grew by 208 bytes. No line there had
//! changed: the compiler had decided anew. But it lies at the end of a fork's calls. So a thread was 10,384 bytes deep on a Mac, where a
//! test is red at 10,240, and it met that place only now and then (#6012). This adds the frames up without a run, so the change itself is
//! red, and each time.
//!
//! It follows the calls that the code names. One through a pointer isn't among them, and neither is an interrupt. If functions call each
//! other in a circle, it goes round no more than once. So a thread can be deeper than this says.
use crate::{Build, Cpu, Sections};
use carrick_elf::{Elf, Machine};
use carrick_wire::{Cursor, index, wrong};
use std::{
    collections::{BTreeMap, BTreeSet},
    iter,
};

/// The ways that have a limit. Each was too deep once.
pub const WAYS: [Way; 2] = [A_FORK, AN_EXECVE];
/// A fork, from where its call makes a process down to whatever asks for memory. Most of the tests have a program that forks. If there is no
/// memory, whoever asks there goes about 3 KiB deeper.
///
/// On a Mac a thread was 10,384 bytes deep when this had 6,688 with the planted mistakes (#6012).
pub const A_FORK: Way = Way {
    what: "a fork",
    from: "carrick_guest_linux::process::makes_one",
    until: "somebody asks for memory",
    to: ASKS_FOR_MEMORY,
    ships: 5_120,
    with_mistakes: 6_144,
};
/// An execve, down to whatever gives its CPU away. Nearly all that it does may wait: for a file, for a turn, or for memory.
///
/// What these frames don't have on x86-64: about 950 bytes below them, 8 for each call, and the program's vector registers on top, which are
/// 1,040. In Debian's image a thread was 10,360 bytes deep when this had 9,800 with the planted mistakes, on the way to the name of `ld.so`
/// (#6012).
pub const AN_EXECVE: Way = Way {
    what: "an execve",
    from: "carrick_guest_linux::exec::execve",
    until: "it gives its CPU away",
    to: &["carrick_kernel::sched::step_aside"],
    ships: 8_448,
    with_mistakes: 9_472,
};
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
    ships: u64,
    /// The same in the kernel with the planted mistakes.
    with_mistakes: u64,
}
impl Way {
    pub fn most(self, how: Build) -> u64 {
        match how {
            Build::Ships => self.ships,
            Build::WithMistakes => self.with_mistakes,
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
pub struct Calls {
    /// By its address.
    all: BTreeMap<u64, Function>,
}
struct Function {
    name: String,
    frame: u64,
    calls: BTreeSet<Called>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Called {
    at: u64,
    /// It's the last thing that the caller does, and the caller's frame has gone by then.
    instead: bool,
}

impl Calls {
    pub fn of(file: &[u8], cpu: Cpu) -> Result<Calls, String> {
        let elf = Elf::parse(file, cpu.machine).map_err(|why| format!("no kernel: {why:?}"))?;
        let sections = Sections::of(file, &elf).ok_or("its sections aren't all there")?;
        let sizes = sections.sizes().ok_or("its list of sizes is cut off")?;
        let codes = sections.codes().ok_or("its functions have no code")?;
        let starts: BTreeSet<_> = codes.keys().copied().collect();
        let named = match cpu.machine {
            Machine::X86_64 => x86_64,
            Machine::AARCH64 => aarch64,
            _ => return Err(format!("nobody knows the calls of {}", cpu.name)),
        };
        let all = codes.into_iter().map(|(at, (name, code))| {
            let calls = named(at, code)
                .into_iter()
                .filter(|call| call.at != at && starts.contains(&call.at));
            let function = Function {
                name,
                frame: sizes.get(&at).copied().unwrap_or(0),
                calls: calls.collect(),
            };
            (at, function)
        });
        Ok(Calls { all: all.collect() })
    }
    /// An error if the kernel has no such function, or if no way leads there. Then the compiler may have put it into its caller, and somebody
    /// has to say where the way begins now.
    pub fn deepest(&self, way: Way) -> Result<Depth, String> {
        let mut looks = Looks {
            calls: self,
            to: way.to,
            known: BTreeMap::new(),
            on_it: BTreeSet::new(),
        };
        let begins = self.all.iter().filter(|(_, its)| its.name == way.from);
        let begins: Vec<_> = begins.map(|(&at, _)| at).collect();
        let depths = begins.into_iter().filter_map(|at| looks.from(at));
        let (bytes, _) = depths
            .max()
            .ok_or_else(|| format!("no calls lead from {} to {}", way.from, way.to.join(" or ")))?;
        let begin = self.all.iter().find(|(at, its)| {
            its.name == way.from
                && looks
                    .known
                    .get(at)
                    .is_some_and(|its| its.is_some_and(|its| its.0 == bytes))
        });
        let mut next = begin.map(|(&at, _)| at);
        let mut steps = Vec::new();
        while let Some(at) = next {
            let Some(function) = self.all.get(&at) else {
                break;
            };
            steps.push((function.frame, function.name.clone()));
            next = looks
                .known
                .get(&at)
                .copied()
                .flatten()
                .and_then(|its| its.1)
        }
        Ok(Depth { bytes, steps })
    }
}
/// How deep it goes from a function on, and which one comes next. `None` if no way leads there.
type Known = Option<(u64, Option<u64>)>;
struct Looks<'a> {
    calls: &'a Calls,
    to: &'a [&'a str],
    known: BTreeMap<u64, Known>,
    on_it: BTreeSet<u64>,
}
impl Looks<'_> {
    fn from(&mut self, at: u64) -> Known {
        if let Some(&known) = self.known.get(&at) {
            return known;
        }
        let function = self.calls.all.get(&at)?;
        let mut deepest = None;
        if self.to.iter().any(|to| function.name.starts_with(to)) {
            deepest = Some((function.frame, None))
        } else if self.on_it.insert(at) {
            for call in &function.calls {
                if self.on_it.contains(&call.at) {
                    continue;
                }
                let below = self.from(call.at).map(|(bytes, _)| {
                    let goes = call.instead || wrong!(OnlyTheLastFrameCounts);
                    (bytes + if goes { 0 } else { function.frame }, Some(call.at))
                });
                deepest = deepest.max(below)
            }
            self.on_it.remove(&at);
        }
        self.known.insert(at, deepest);
        deepest
    }
}
/// `bl` and `b`: Arm DDI 0487, C6.2. Each instruction is a word, and the place is in words from there, in 26 bits with a sign.
fn aarch64(at: u64, code: &[u8]) -> Vec<Called> {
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
    calls.collect()
}
/// `call` and `jmp`: Intel SDM Vol. 2, one byte and how far it is from its end, in 32 bits. Nobody here knows where an instruction begins. So
/// this looks at each byte, and only a place where a function begins counts. Hardly any other four bytes say one.
fn x86_64(at: u64, code: &[u8]) -> Vec<Called> {
    let calls = code.windows(5).enumerate().filter_map(|(n, bytes)| {
        let mut left = Cursor::new(bytes);
        let instead = match left.take::<u8>()? {
            0xe8 => false,
            0xe9 => true,
            _ => return None,
        };
        let far = left.take::<u32>()?.cast_signed();
        let end = at.wrapping_add(n as u64 + 5);
        let at = end.wrapping_add_signed(far.into());
        Some(Called { at, instead })
    });
    calls.collect()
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
}

#[cfg(test)]
mod tests {
    use super::*;

    const WAY: Way = Way {
        what: "one",
        from: "a",
        until: "it is there",
        to: &["end"],
        ships: 0,
        with_mistakes: 0,
    };
    /// Each with its frame, and whom it calls. Its address is its place here.
    fn calls(all: &[(&str, u64, &[u64])]) -> Calls {
        let all = all.iter().enumerate().map(|(at, &(name, frame, calls))| {
            let calls = calls.iter().map(|&at| Called { at, instead: false });
            let name = name.into();
            let function = Function {
                name,
                frame,
                calls: calls.collect(),
            };
            (at as u64, function)
        });
        Calls { all: all.collect() }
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
    fn calls_are_read_from_the_code() {
        let found = |all: Vec<Called>| -> Vec<_> {
            all.iter().map(|call| (call.at, call.instead)).collect()
        };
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
}
