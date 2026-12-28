//! Follows a kernel's stack with the tables that the compiler has made for that (`.eh_frame`), so nobody needs a frame pointer.
//!
//! The rules are those of DWARF 5, section 6.4, and of each CPU's own ABI: which registers a function gives back as it got them. Every step is
//! checked against the kernel's code. What isn't certain ends the stack, and [`StackEnd`] says why.
use crate::{
    BadImage, Call, Cut, GuestVa, KernelImage, Memory, NoWay, Root, Stack, StackEnd, image::loaded,
    read_into,
};
use carrick_elf::{Address, Machine, SegmentFlags};
use carrick_machine::{KernelVa, Registers, TableRegister};
use carrick_wire::{Cursor, Racy, index, wrong};
use gimli::{
    BaseAddresses, CfaRule, CieOrFde, EhFrame, EhFrameOffset, EndianSlice, LittleEndian, Register,
    RegisterRule, UnwindContext, UnwindSection,
};

/// Nobody follows more calls than that.
const MOST_CALLS: usize = 128;
/// No stack of a kernel is longer.
const LONGEST: usize = 16 << 10;
const PAGE: usize = 4096;
/// Bare: an entry of a stack.
const WORD: u64 = size_of::<u64>() as u64;

/// A kernel's tables, and its code to check them against.
pub struct Unwind {
    machine: Machine,
    /// `.eh_frame`, and where the linker has put it. No machine loads it.
    frames: Vec<u8>,
    frames_at: u64,
    /// Every function that has a table, by where it begins. None reaches into the next one.
    functions: Vec<Function>,
    code: Vec<Code>,
}
#[derive(Clone, Copy)]
struct Function {
    from: u64,
    to: u64,
    table: EhFrameOffset<usize>,
}
struct Code {
    from: u64,
    bytes: Vec<u8>,
}
/// The part of a stack that is in use, as it was at one moment. Whoever has it needs the machine no more.
pub struct StackCopy {
    from: u64,
    bytes: Vec<u8>,
}
impl StackCopy {
    /// From the stack pointer up to the page behind which nothing is, or as long as a stack may be. The pages of two stacks never touch: each has
    /// one below it that isn't there.
    pub fn of(
        memory: &(impl Memory + ?Sized),
        root: Root,
        sp: KernelVa,
    ) -> Result<StackCopy, NoWay> {
        let mut bytes = vec![0; LONGEST];
        let all = Racy::of(&mut bytes);
        let from = root.at(sp);
        let mut len = 0;
        // Each piece ends where a page does.
        let mut piece = PAGE.saturating_sub(index(sp.0) % PAGE);
        while let Some(part) = all.part(len, piece) {
            let next = from.plus(len as u64).ok_or(NoWay::NoAddress);
            match next.and_then(|next: GuestVa| read_into(memory, next, &part)) {
                Ok(()) => len = len.saturating_add(piece),
                Err(why) if len == 0 => return Err(why),
                Err(_) => break,
            }
            piece = PAGE.min(LONGEST.saturating_sub(len));
            if piece == 0 {
                break;
            }
        }
        bytes.truncate(len);
        let from = sp.0;
        Ok(StackCopy { from, bytes })
    }
    fn word(&self, at: u64) -> Option<u64> {
        let skip = at.checked_sub(self.from)?;
        Cursor::starting(&self.bytes, index(skip))?.take()
    }
    /// Where a stack pointer may be. The end is one of them: there nothing is left.
    fn may_begin_at(&self, sp: u64) -> bool {
        let skip = sp.checked_sub(self.from);
        skip.is_some_and(|skip| skip <= self.bytes.len() as u64)
    }
}

type Slice<'a> = EndianSlice<'a, LittleEndian>;
/// Why the next frame isn't there. `None`: there is none, and that's how it should be.
type Next = Result<Option<(Call, Registers)>, Cut>;

impl Unwind {
    /// Reads the tables of a kernel's file. A shipped one has them for its assembly only: `kernel-with-names` of carrick-ladder builds the same kernel with
    /// all of them.
    pub fn of(image: &KernelImage<'_>) -> Result<Unwind, BadImage> {
        const SECTION: &str = ".eh_frame";
        let frames = image.elf.section(SECTION).ok_or(BadImage::NoTables)?;
        let Address(frames_at) = image.elf.address_of(SECTION).ok_or(BadImage::NoTables)?;
        let code = loaded(&image.elf).filter(|(s, _)| s.flags.has(SegmentFlags::EXECUTE));
        let code = code.map(|(segment, bytes)| {
            let bytes = bytes.ok_or(BadImage::CutOff)?.to_vec();
            let from = segment.address.0;
            Ok(Code { from, bytes })
        });
        let mut unwind = Unwind {
            machine: image.machine,
            frames: frames.to_vec(),
            frames_at,
            functions: Vec::new(),
            code: code.collect::<Result<_, _>>()?,
        };
        unwind.functions = unwind.all_functions().ok_or(BadImage::NoTables)?;
        Ok(unwind)
    }
    /// For tests that follow nothing.
    #[cfg(test)]
    pub(crate) fn without_tables() -> Unwind {
        Unwind {
            machine: Machine::X86_64,
            frames: Vec::new(),
            frames_at: 0,
            functions: Vec::new(),
            code: Vec::new(),
        }
    }
    fn section(&self) -> (EhFrame<Slice<'_>>, BaseAddresses) {
        let section = EhFrame::new(&self.frames, LittleEndian);
        let bases = BaseAddresses::default().set_eh_frame(self.frames_at);
        (section, bases)
    }
    fn all_functions(&self) -> Option<Vec<Function>> {
        let (section, bases) = self.section();
        let mut all = Vec::new();
        let mut entries = section.entries(&bases);
        while let Some(entry) = entries.next().ok()? {
            let CieOrFde::Fde(partial) = entry else {
                continue;
            };
            let table = partial.offset();
            let table = EhFrameOffset(table);
            let fde = partial.parse(EhFrame::cie_from_offset).ok()?;
            let (from, to) = (fde.initial_address(), fde.end_address());
            all.push(Function { from, to, table })
        }
        all.sort_unstable_by_key(|function| function.from);
        let apart = all.is_sorted_by(|one, next| one.to <= next.from);
        apart.then_some(all)
    }
    fn function(&self, at: u64) -> Option<Function> {
        let next = self
            .functions
            .partition_point(|function| function.from <= at);
        let function = *self.functions.get(next.checked_sub(1)?)?;
        (at < function.to).then_some(function)
    }
    fn begins_a_function(&self, at: u64) -> bool {
        self.function(at)
            .is_some_and(|function| function.from == at)
    }
    /// Whether the instruction in front of `at` is a call.
    fn has_a_call_before(&self, at: u64) -> bool {
        let before = |len: usize| self.instructions(at.checked_sub(len as u64)?, len);
        if self.machine == Machine::AARCH64 {
            let call = before(4).and_then(|bytes| Cursor::new(bytes).take::<u32>());
            // Arm's manual, C6.2: BL, and BLR.
            return call.is_some_and(|call| {
                call & 0xfc00_0000 == 0x9400_0000 || call & 0xffff_fc1f == 0xd63f_0000
            });
        }
        // The same with four bytes that say how far away it is.
        let near = before(5).is_some_and(|bytes| bytes.first() == Some(&0xe8));
        let through = (2..=8).filter_map(before).any(|bytes| match bytes {
            // A prefix, for the registers from r8 on.
            [0x40..=0x4f, rest @ ..] => calls_through(rest),
            _ => calls_through(bytes),
        });
        near || through
    }

    /// Follows `stack` from where `registers` stand.
    pub fn follow(&self, registers: &Registers, stack: &StackCopy) -> Stack {
        let mut context = UnwindContext::new();
        let mut registers = registers.clone();
        let mut calls = Vec::new();
        let mut call = Call::At(registers.pc);
        let end = loop {
            if calls.len() >= MOST_CALLS {
                break StackEnd::Cut(Cut::TooDeep);
            }
            calls.push(call);
            match self.caller(call, &registers, stack, &mut context) {
                Ok(Some((next, its))) => (call, registers) = (next, its),
                Ok(None) => break StackEnd::Whole,
                Err(why) => break StackEnd::Cut(why),
            }
        };
        if wrong!(TheFirstCallIsLeftOut) {
            calls.remove(0);
        }
        Stack { calls, end }
    }
    /// Who has called the function at `call`, and the registers as they'll be when it returns there.
    fn caller(
        &self,
        call: Call,
        registers: &Registers,
        stack: &StackCopy,
        context: &mut UnwindContext<usize>,
    ) -> Next {
        let KernelVa(place) = call.place();
        let stands = matches!(call, Call::At(_));
        let function = self.function(place).ok_or(Cut::NoTable)?;
        let (section, bases) = self.section();
        let table = section
            .fde_from_offset(&bases, function.table, EhFrame::cie_from_offset)
            .map_err(|_| Cut::NoTable)?;
        let returns_to = table.cie().return_address_register();
        let from_a_trap = table.is_signal_trampoline();
        let row = table
            .unwind_info_for_address(&section, &bases, context, place)
            .map_err(|_| Cut::TableTooHard)?;
        let CfaRule::RegisterAndOffset { register, offset } = row.cfa() else {
            return Err(Cut::TableTooHard);
        };
        let base = registers.get(TableRegister(register.0));
        let frame = base.and_then(|base| base.checked_add_signed(*offset));
        let frame = frame.ok_or(Cut::TableTooHard)?;

        // What the caller had in this register. `None`: nobody knows.
        let before = |register: Register| match row.register(register) {
            Some(RegisterRule::Offset(offset)) => {
                let at = frame.checked_add_signed(offset);
                let word = at.and_then(|at| stack.word(at));
                word.map(Some).ok_or(Cut::OutsideTheStack)
            }
            Some(RegisterRule::ValOffset(offset)) => Ok(frame.checked_add_signed(offset)),
            Some(RegisterRule::Register(other)) => Ok(registers.get(TableRegister(other.0))),
            Some(RegisterRule::SameValue) => Ok(registers.get(TableRegister(register.0))),
            // Nobody has said anything about it. Then a function gives back what its ABI says, and a trap gives back all.
            None if from_a_trap || self.is_given_back(register) => {
                Ok(registers.get(TableRegister(register.0)))
            }
            // Where a leaf goes back to is still where its caller has put it. Whoever has called somebody has none there any more.
            None if register == returns_to && stands => {
                Ok(registers.get(TableRegister(register.0)))
            }
            None
            | Some(
                RegisterRule::Undefined
                | RegisterRule::Expression(_)
                | RegisterRule::ValExpression(_)
                | RegisterRule::Architectural
                | RegisterRule::Constant(_),
            ) => Ok(None),
        };
        if row.register(returns_to) == Some(RegisterRule::Undefined) {
            return Ok(None);
        }
        let next = before(returns_to)?.ok_or(Cut::TableTooHard)?;
        if next == 0 {
            return Ok(None);
        }
        let mut its = Registers::at(KernelVa(next));
        let stack_pointer = Register(self.stack_pointer().0);
        for number in 0..=self.last_register() {
            let register = Register(number);
            if register == returns_to || register == stack_pointer {
                continue;
            }
            if let Some(value) = before(register)? {
                its.set(TableRegister(number), value);
            }
        }
        let sp = match row.register(stack_pointer) {
            None => Some(frame),
            Some(_) => before(stack_pointer)?,
        };
        let sp = sp.ok_or(Cut::TableTooHard)?;
        its.set(self.stack_pointer(), sp);
        let was = registers.get(self.stack_pointer());
        // A leaf on arm64 may have no frame of its own. Everybody else has one, so this ends.
        let grows = was.is_none_or(|was| sp > was || (sp == was && stands));
        if !grows || !stack.may_begin_at(sp) || !sp.is_multiple_of(WORD) {
            return Err(Cut::OutsideTheStack);
        }
        let next = KernelVa(next);
        let call = if from_a_trap {
            Call::At(next)
        } else if self.has_a_call_before(next.0) {
            Call::BackTo(next)
        } else if self.begins_a_function(next.0) {
            // Nobody called it. Whoever made the stack put it there, for a thread that begins.
            Call::At(next)
        } else {
            return Err(Cut::NoCallThere);
        };
        Ok(Some((call, its)))
    }
    /// Where the tables have it.
    pub fn stack_pointer(&self) -> TableRegister {
        TableRegister(if self.machine == Machine::AARCH64 {
            31
        } else {
            7
        })
    }
    /// Whether a CPU stands where the kernel waits for an interrupt, or right behind that. Only on arm64: KVM knows by itself.
    pub fn waits_for_an_interrupt(&self, KernelVa(at): KernelVa) -> bool {
        /// Arm's manual, C6.2: WFI.
        const WFI: u32 = 0xd503_207f;
        const LEN: usize = size_of::<u32>();
        let places = [Some(at), at.checked_sub(LEN as u64)];
        let mut calls = places.into_iter().flatten().filter_map(|at| {
            let bytes = self.instructions(at, LEN)?;
            Cursor::new(bytes).take::<u32>()
        });
        self.machine == Machine::AARCH64 && calls.any(|call| call == WFI)
    }
    /// Bare: the kernel's own code.
    fn instructions(&self, from: u64, len: usize) -> Option<&[u8]> {
        self.code.iter().find_map(|code| {
            let skip = index(from.checked_sub(code.from)?);
            Cursor::starting(&code.bytes, skip)?.bytes(len)
        })
    }
    fn last_register(&self) -> u16 {
        if self.machine == Machine::AARCH64 {
            30
        } else {
            15
        }
    }
    /// The System V ABI for x86-64, 3.2.1, and Arm's AAPCS64, 6.1.1.
    fn is_given_back(&self, Register(number): Register) -> bool {
        if self.machine == Machine::AARCH64 {
            (19..=29).contains(&number)
        } else {
            matches!(number, 3 | 6 | 12..=15)
        }
    }
}
/// Whether these bytes are one whole call through a register or through memory, without a prefix. Intel's manual, volume 2: CALL is FF, with 2 in
/// the middle field of the byte behind it. Tables 2-2 and 2-3 say how many bytes that one needs behind it.
///
/// Bare: an instruction's bytes.
fn calls_through(call: &[u8]) -> bool {
    let [0xff, how, rest @ ..] = call else {
        return false;
    };
    let (mode, does, by) = (how >> 6, (how >> 3) & 7, how & 7);
    let scale = (mode != 3 && by == 4).then(|| rest.first().map(|scale| scale & 7));
    let far: usize = match mode {
        0 if by == 5 || scale == Some(Some(5)) => 4,
        1 => 1,
        2 => 4,
        _ => 0,
    };
    does == 2 && rest.len() == far.saturating_add(scale.is_some().into())
}
