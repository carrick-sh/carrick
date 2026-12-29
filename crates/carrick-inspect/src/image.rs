//! The kernel's own file: which kernel it is, and what only the file knows of it.
use crate::{KernelId, Memory, NotRead};
use carrick_elf::{BadElf, Elf, FileHeader, Machine, Segment, SegmentFlags, SegmentKind};
use carrick_machine::{Gpa, KernelVa};
use carrick_wire::{Cursor, Racy, ThreadMap, bytes_of, wrong};
use sha2::{Digest, Sha256};
use std::fmt;

/// A kernel's file, or one that somebody has built beside it to have more names in it. That is as good, if a machine loads the same bytes from
/// both: [`KernelImage::id`].
#[derive(Clone, Copy)]
pub struct KernelImage<'a> {
    pub(crate) elf: Elf<'a>,
    pub(crate) machine: Machine,
    id: KernelId,
}
/// Why a file is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadImage {
    /// It's no kernel for a CPU that we know, or it's damaged.
    NoKernel(BadElf),
    /// A part of it that a machine loads isn't in the file.
    CutOff,
    /// It is another kernel. Every address in it may mean something else, so nothing in it can be used. This happens if somebody builds a kernel
    /// once more with all its types in it (`debuginfo=2`): the compiler makes other code then.
    AnotherKernel {
        /// The one that was asked for.
        wanted: KernelId,
        /// What the file is.
        is: KernelId,
    },
    /// This memory has another kernel in it, or none. The first place where they differ.
    NotInMemory(Gpa),
    /// Nobody can say what is in memory there.
    Unreadable(Gpa, NotRead),
    /// It has no tables to follow a stack with, or they are damaged.
    NoTables,
    /// Its names or lines are damaged.
    NoNames,
    /// It has functions with lines, and doesn't say in which file each of them stands. A kernel with nothing but line tables is like that, and a line
    /// alone says something else: [`Named::line`](crate::Named::line).
    NoDeclarations,
    /// It has no [`ThreadMap`].
    NoThreadMap,
    /// It has no address for this name.
    NoSymbol(&'static str),
}
impl fmt::Display for BadImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BadImage::NoKernel(why) => {
                write!(f, "that's no kernel for a CPU that we know: {why:?}")
            }
            BadImage::CutOff => write!(f, "the file ends too early"),
            BadImage::AnotherKernel { wanted, is } => {
                write!(f, "that's another kernel: {is}, and not {wanted}")
            }
            BadImage::NotInMemory(Gpa(at)) => {
                write!(
                    f,
                    "the machine runs another kernel: at {at:#x} it has other bytes"
                )
            }
            BadImage::Unreadable(Gpa(at), why) => {
                write!(f, "nobody can read the kernel at {at:#x}: {why:?}")
            }
            BadImage::NoTables => write!(f, "it has no tables to follow a stack with"),
            BadImage::NoNames => write!(f, "its names or lines are damaged"),
            BadImage::NoDeclarations => {
                write!(
                    f,
                    "it doesn't say in which file each function stands: build it with `debuginfo=limited`"
                )
            }
            BadImage::NoThreadMap => write!(f, "it doesn't say where its threads are"),
            BadImage::NoSymbol(name) => write!(f, "it doesn't say where `{name}` is"),
        }
    }
}
impl std::error::Error for BadImage {}

impl<'a> KernelImage<'a> {
    /// Bare: a file's bytes.
    pub fn parse(file: &'a [u8]) -> Result<KernelImage<'a>, BadImage> {
        let known = [Machine::X86_64, Machine::AARCH64];
        let machine = match FileHeader::read(file, Machine::X86_64) {
            Err(BadElf::AnotherMachine(machine)) if known.contains(&machine) => machine,
            Ok(header) => header.machine,
            Err(why) => return Err(BadImage::NoKernel(why)),
        };
        let elf = Elf::parse(file, machine).map_err(BadImage::NoKernel)?;
        let mut hash = Sha256::new();
        hash.update(bytes_of(&machine));
        for (segment, bytes) in loaded(&elf) {
            if !wrong!(WhereItGoesDoesntMatter) {
                hash.update(bytes_of(&segment.physical));
                hash.update(bytes_of(&segment.address));
                hash.update(bytes_of(&segment.memory_len));
            }
            hash.update(bytes_of(&segment.file_len));
            hash.update(bytes.ok_or(BadImage::CutOff)?);
        }
        let id = KernelId(hash.finalize().into());
        Ok(KernelImage { elf, machine, id })
    }
    /// The same, for whoever knows which kernel it has to be.
    ///
    /// Bare: a file's bytes.
    pub fn parse_as(file: &'a [u8], wanted: KernelId) -> Result<KernelImage<'a>, BadImage> {
        let image = KernelImage::parse(file)?;
        let is = image.id;
        if is != wanted && !wrong!(AnyKernelsFileWillDo) {
            return Err(BadImage::AnotherKernel { wanted, is });
        }
        Ok(image)
    }
    /// Which kernel it is.
    pub fn id(&self) -> KernelId {
        self.id
    }
    /// For which CPU.
    pub fn machine(&self) -> Machine {
        self.machine
    }
    /// Whether this is the kernel in `memory`. It looks at all that no kernel ever changes: its code and its constants.
    pub fn is_in(&self, memory: &(impl Memory + ?Sized)) -> Result<(), BadImage> {
        const AT_ONCE: usize = 4096;
        for (segment, bytes) in loaded(&self.elf) {
            if segment.flags.has(SegmentFlags::WRITE) {
                continue;
            }
            let mut at = Gpa(segment.physical.0);
            for piece in bytes.ok_or(BadImage::CutOff)?.chunks(AT_ONCE) {
                let mut there = vec![0; piece.len()];
                let read = memory.read(at, &Racy::of(&mut there));
                read.map_err(|why| BadImage::Unreadable(at, why))?;
                if there != piece && !wrong!(OtherCodeIsOverlooked) {
                    return Err(BadImage::NotInMemory(at));
                }
                at = Gpa(at.0.saturating_add(piece.len() as u64));
            }
        }
        Ok(())
    }
    /// Where one of the kernel's names is.
    ///
    /// Bare: a name in a file.
    pub fn symbol(&self, name: &'static str) -> Result<KernelVa, BadImage> {
        let mut symbols = self.elf.symbols();
        let found = symbols.find(|(_, is)| *is == name.as_bytes());
        let (symbol, _) = found.ok_or(BadImage::NoSymbol(name))?;
        Ok(KernelVa(symbol.at.0))
    }
    /// Whether a machine runs what is there.
    pub(crate) fn is_code(&self, KernelVa(at): KernelVa) -> bool {
        loaded(&self.elf).any(|(segment, _)| {
            let inside = at.checked_sub(segment.address.0);
            let there = inside.is_some_and(|inside| inside < segment.memory_len);
            there && segment.flags.has(SegmentFlags::EXECUTE)
        })
    }
    /// Where the loader puts something that belongs to the kernel's file. `None` if it doesn't.
    pub fn physical(&self, KernelVa(at): KernelVa) -> Option<Gpa> {
        loaded(&self.elf).find_map(|(segment, _)| {
            let inside = at.checked_sub(segment.address.0)?;
            let there = inside < segment.memory_len;
            there.then(|| segment.physical.0.checked_add(inside).map(Gpa))?
        })
    }
    /// Where its threads are.
    pub fn thread_map(&self) -> Result<ThreadMap, BadImage> {
        let map = self.elf.section(ThreadMap::SECTION);
        map.and_then(|map| Cursor::new(map).take())
            .ok_or(BadImage::NoThreadMap)
    }
}
/// What a machine loads, and `None` for the bytes if they aren't all in the file.
///
/// Bare: a file's bytes.
pub(crate) fn loaded<'a>(elf: &Elf<'a>) -> impl Iterator<Item = (Segment, Option<&'a [u8]>)> {
    let segments = elf.segments().filter(|s| s.kind == SegmentKind::LOAD);
    segments.map(|segment| (segment, elf.contents(&segment)))
}

/// Small files for tests.
#[cfg(test)]
pub(crate) mod made {
    use super::*;
    use carrick_elf::{Address, FileKind, FileOffset, Ident, Section, Symbol};

    pub const CODE_AT: u64 = 0xffff_ffff_8000_0000;
    fn header() -> FileHeader {
        FileHeader {
            ident: Ident::ELF64,
            kind: FileKind::FIXED,
            machine: Machine::X86_64,
            version: 1,
            entry: Address(CODE_AT),
            segments: FileOffset(size_of::<FileHeader>() as u64),
            sections: FileOffset(0),
            flags: 0,
            own_len: size_of::<FileHeader>() as u16,
            segment_len: size_of::<Segment>() as u16,
            segment_count: 1,
            section_len: size_of::<Section>() as u16,
            section_count: 0,
            section_names: 0,
        }
    }
    /// A kernel with this code and nothing else.
    pub fn kernel(code: [u8; 8]) -> Vec<u8> {
        kernel_with(code, |_| ())
    }
    /// The same, if a machine loads it in another way.
    pub fn kernel_with(code: [u8; 8], other: impl Fn(&mut Segment)) -> Vec<u8> {
        let mut segment = Segment {
            kind: SegmentKind::LOAD,
            flags: SegmentFlags(SegmentFlags::READ.0 | SegmentFlags::EXECUTE.0),
            offset: FileOffset((size_of::<FileHeader>() + size_of::<Segment>()) as u64),
            address: Address(CODE_AT),
            physical: Address(0x1000),
            file_len: 8,
            memory_len: 8,
            align: 1,
        };
        other(&mut segment);
        [bytes_of(&header()), bytes_of(&segment), &code].concat()
    }
    /// The same file with names for its functions: where each begins behind [`CODE_AT`], and how long it is.
    pub fn with_names(file: &[u8], functions: &[(&str, u64, u64)]) -> Vec<u8> {
        let mut names = vec![0];
        let mut symbols = Vec::new();
        for (name, skip, len) in functions {
            let symbol = Symbol {
                name: names.len() as u32,
                info: 2,
                other: 0,
                section: 0,
                at: Address(CODE_AT + skip),
                len: *len,
            };
            symbols.extend_from_slice(bytes_of(&symbol));
            names.extend_from_slice(name.as_bytes());
            names.push(0);
        }
        let symbols_at = file.len() as u64;
        let names_at = symbols_at + symbols.len() as u64;
        // The first one has the names, for the symbols and for the sections.
        let section = |kind, offset, len| Section {
            name: 0,
            kind,
            flags: 0,
            address: Address(0),
            offset: FileOffset(offset),
            len,
            link: 0,
            info: 0,
            align: 1,
            entry_len: 0,
        };
        let sections = [
            section(3, names_at, names.len() as u64),
            section(2, symbols_at, symbols.len() as u64),
        ];
        let header = FileHeader {
            sections: FileOffset(names_at + names.len() as u64),
            section_count: 2,
            ..header()
        };
        let (_, rest) = file.split_at(size_of::<FileHeader>());
        let [first, second] = &sections;
        let parts = [bytes_of(&header), rest, &symbols, &names];
        let sections = [bytes_of(first), bytes_of(second)];
        [parts.concat(), sections.concat()].concat()
    }
}
#[cfg(test)]
mod tests {
    use super::{made::*, *};
    use carrick_elf::Address;

    #[test]
    fn another_kernels_file_is_refused() {
        let [ours, other] = [[0x90; 8], [0x91; 8]].map(kernel);
        let wanted = KernelImage::parse(&ours).expect("a kernel").id();
        let is = KernelImage::parse(&other).expect("a kernel").id();
        assert_ne!(wanted, is);
        let refused = KernelImage::parse_as(&other, wanted).map(|image| image.id());
        let says = "it has other code";
        assert_eq!(
            refused,
            Err(BadImage::AnotherKernel { wanted, is }),
            "{says}"
        );

        let named = with_names(&ours, &[("begin", 0, 8)]);
        let named = KernelImage::parse_as(&named, wanted).expect("only a name is new in it");
        assert_eq!(named.symbol("begin"), Ok(KernelVa(CODE_AT)));
        assert_eq!(named.physical(KernelVa(CODE_AT + 7)), Some(Gpa(0x1007)));
        assert_eq!(named.physical(KernelVa(CODE_AT + 8)), None);
    }
    /// The same bytes at another place are another kernel.
    #[test]
    fn where_a_kernel_goes_is_part_of_it() {
        let id = |file: Vec<u8>| KernelImage::parse(&file).expect("a kernel").id();
        let ours = id(kernel([0x90; 8]));
        let others = [
            |to: &mut Segment| to.physical = Address(0x2000),
            |to: &mut Segment| to.address = Address(CODE_AT + 0x1000),
            |to: &mut Segment| to.memory_len = 16,
        ];
        for other in others {
            assert_ne!(ours, id(kernel_with([0x90; 8], other)), "it goes elsewhere");
        }
    }
    /// A file belongs to a machine only if the machine has its code, to the last byte.
    #[test]
    fn a_machine_has_one_kernel() {
        /// What is at 0x1000.
        struct Code([u8; 8]);
        impl Memory for Code {
            fn read(&self, at: Gpa, into: &Racy<'_>) -> Result<(), NotRead> {
                assert_eq!((at, into.len()), (Gpa(0x1000), 8));
                into.copy_from(&self.0);
                Ok(())
            }
        }
        let file = kernel([0x90; 8]);
        let image = KernelImage::parse(&file).expect("a kernel");
        assert_eq!(image.is_in(&Code([0x90; 8])), Ok(()));
        let other = image.is_in(&Code([0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0]));
        assert_eq!(
            other,
            Err(BadImage::NotInMemory(Gpa(0x1000))),
            "it runs other code"
        );
    }
    #[test]
    fn a_file_that_is_cut_off_is_no_kernel() {
        let file = kernel([0x90; 8]);
        let short = KernelImage::parse(file.split_last().expect("some bytes").1);
        assert_eq!(short.map(|image| image.id()), Err(BadImage::CutOff));
    }
}
