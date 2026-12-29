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
    /// Of a stack that nobody can read, such as a program's. Whatever needs a word of it says so.
    pub fn unread(KernelVa(sp): KernelVa) -> StackCopy {
        let bytes = Vec::new();
        StackCopy { from: sp, bytes }
    }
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
        // Whoever samples keeps many of these, and most stacks are short.
        if !wrong!(ACopyKeepsItsRoom) {
            bytes.shrink_to_fit()
        }
        let from = sp.0;
        Ok(StackCopy { from, bytes })
    }
    fn word(&self, at: u64) -> Option<u64> {
        let skip = at.checked_sub(self.from)?;
        Cursor::starting(&self.bytes, index(skip))?.take()
    }
    /// Where it ends. Behind each stack of a kernel's a page isn't there, also behind those that its CPUs begin on. So whoever reads one from any
    /// place in it comes to its very end.
    fn end(&self) -> Option<u64> {
        self.from.checked_add(self.bytes.len() as u64)
    }
    /// How long it is, and how much room it takes.
    #[cfg(test)]
    pub(crate) fn size(&self) -> (usize, usize) {
        (self.bytes.len(), self.bytes.capacity())
    }
    /// Where a stack pointer may be. The end is one of them: there nothing is left.
    fn may_begin_at(&self, sp: u64) -> bool {
        let skip = sp.checked_sub(self.from);
        skip.is_some_and(|skip| skip <= self.bytes.len() as u64)
    }
}

/// Where the kernel's half of all addresses begins, on both CPUs.
const KERNELS_HALF: u64 = 1 << 63;
type Slice<'a> = EndianSlice<'a, LittleEndian>;
/// Why the next frame isn't there. `None`: there is none, and that's how it should be.
type Next = Result<Option<(Call, Registers)>, Cut>;

impl Unwind {
    /// Reads the tables of a kernel's file. A shipped one has none, and is refused: `kernel-with-names` of carrick-ladder builds the same kernel with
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
        if wrong!(AnybodyMayHaveCalled) {
            return true;
        }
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
            if calls.len() >= MOST_CALLS && !wrong!(AStackMayGoOnForEver) {
                break StackEnd::Cut(Cut::TooDeep);
            }
            calls.push(call);
            match self.caller(call, &registers, stack, &mut context) {
                Ok(Some((next, its))) => (call, registers) = (next, its),
                Ok(None) => break StackEnd::Whole,
                Err(Cut::OutsideTheStack) if wrong!(ACutStackIsWhole) => break StackEnd::Whole,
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
        let sp = registers.get(self.stack_pointer());
        let is_popped = |offset: i64| {
            let at = frame.checked_add_signed(offset);
            let below = at.zip(sp).is_some_and(|(at, sp)| at < sp);
            stands && below && !wrong!(APoppedRegisterIsLost)
        };
        let before = |register: Register| match row.register(register) {
            // The compiler says nothing when a function takes back what it has put there. But what lies below the stack pointer is nobody's any
            // more, and so the register has its own again.
            Some(RegisterRule::Offset(offset)) if register != returns_to && is_popped(offset) => {
                Ok(registers.get(TableRegister(register.0)))
            }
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
        // Nobody in the kernel has called it if it was a program that trapped.
        if from_a_trap && next < KERNELS_HALF {
            return Ok(None);
        }
        // Whoever makes a stack puts a 0 there for the first function, whose frame ends where the stack does. Anywhere else somebody has written
        // over the stack.
        if next == 0 {
            let is_the_first = Some(frame) == stack.end() || wrong!(AnyZeroIsTheBeginning);
            return if is_the_first {
                Ok(None)
            } else {
                Err(Cut::NoCallThere)
            };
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
        if (!grows && !wrong!(AStackMayGoBack))
            || !stack.may_begin_at(sp)
            || !(sp.is_multiple_of(WORD) || wrong!(AStackMayStandAnywhere))
        {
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
        self.machine == Machine::AARCH64
            && calls.any(|call| call == WFI)
            && !wrong!(NobodyIsSeenToWait)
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
            (19..=29).contains(&number) || (wrong!(EveryRegisterComesBack) && number <= 30)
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
    (does == 2 || wrong!(AnyFfIsACall)) && rest.len() == far.saturating_add(scale.is_some().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrick_wire::bytes_of;
    use gimli::{
        Encoding, Format, X86_64,
        write::{
            Address, CallFrameInstruction, CommonInformationEntry, EhFrame, EndianVec,
            FrameDescriptionEntry, FrameTable,
        },
    };

    const CODE: u64 = 0xffff_8000_0000_1000;
    const STACK: u64 = 0xffff_8000_0010_0000;
    /// `inner` puts rbx on the stack, changes it, takes it back and returns.
    const INNER: [u8; 7] = [0x53, 0x31, 0xdb, 0x90, 0x90, 0x5b, 0xc3];
    const BEHIND_THE_POP: u64 = CODE + 6;
    /// `outer` begins 16 bytes later. It keeps its frame by rbx, calls `inner` and returns.
    const OUTER: u64 = CODE + 16;
    const BACK: u64 = OUTER + 5;
    /// What an exception comes to 16 bytes after that.
    const TRAP: u64 = CODE + 32;

    /// The three functions, with the tables that a compiler writes for them.
    fn unwind() -> Unwind {
        let encoding = Encoding {
            format: Format::Dwarf32,
            version: 1,
            address_size: 8,
        };
        let mut table = FrameTable::default();
        let common = || {
            let mut common = CommonInformationEntry::new(encoding, 1, -8, X86_64::RA);
            common.add_instruction(CallFrameInstruction::Cfa(X86_64::RSP, 8));
            common.add_instruction(CallFrameInstruction::Offset(X86_64::RA, -8));
            common
        };
        let plain = table.add_cie(common());
        let mut trap = common();
        trap.signal_trampoline = true;
        let trap = table.add_cie(trap);
        let function = |at, len| FrameDescriptionEntry::new(Address::Constant(at), len);
        let mut inner = function(CODE, 7);
        inner.add_instruction(1, CallFrameInstruction::CfaOffset(16));
        inner.add_instruction(1, CallFrameInstruction::Offset(X86_64::RBX, -16));
        // Only that the stack is shorter. That's what a compiler says of a pop.
        inner.add_instruction(6, CallFrameInstruction::CfaOffset(8));
        table.add_fde(plain, inner);
        let mut outer = function(OUTER, 6);
        outer.add_instruction(0, CallFrameInstruction::Cfa(X86_64::RBX, 8));
        table.add_fde(plain, outer);
        table.add_fde(trap, function(TRAP, 1));
        let mut frames = EhFrame(EndianVec::new(LittleEndian));
        table.write_eh_frame(&mut frames).expect("a table");

        let mut bytes = INNER.to_vec();
        bytes.resize(16, 0xcc);
        bytes.extend([0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]);
        bytes.resize(33, 0xcc);
        let mut unwind = Unwind {
            frames: frames.0.into_vec(),
            code: vec![Code { from: CODE, bytes }],
            ..Unwind::without_tables()
        };
        unwind.functions = unwind.all_functions().expect("three functions");
        unwind
    }
    fn stack(words: [u64; 2]) -> StackCopy {
        StackCopy {
            from: STACK,
            bytes: bytes_of(&words).to_vec(),
        }
    }
    fn registers(pc: u64, rbx: u64) -> Registers {
        let mut registers = Registers::at(KernelVa(pc));
        registers.set(TableRegister(X86_64::RSP.0), STACK);
        registers.set(TableRegister(X86_64::RBX.0), rbx);
        registers
    }

    /// `outer`'s frame is found by rbx. Right behind the pop that is in the register again, and its old slot is below the stack.
    #[test]
    fn a_function_that_ends_gives_its_registers_back() {
        let stack = stack([BACK, 0]);
        let at = registers(BEHIND_THE_POP, STACK + 8);
        let found = unwind().follow(&at, &stack);
        let calls = [KernelVa(BEHIND_THE_POP), KernelVa(BACK)];
        let whole = Stack {
            calls: vec![Call::At(calls[0]), Call::BackTo(calls[1])],
            end: StackEnd::Whole,
        };
        assert_eq!(found, whole, "its caller is found");
    }
    /// What isn't certain ends a stack, and says so.
    #[test]
    fn a_stack_that_ends_too_early_is_cut() {
        let follow = |pc, rbx, words: &[u64]| {
            let bytes = words.iter().flat_map(bytes_of).copied().collect();
            let copy = StackCopy { from: STACK, bytes };
            let found = unwind().follow(&registers(pc, rbx), &copy);
            (found.calls.len(), found.end)
        };
        let cut = |calls, why| (calls, StackEnd::Cut(why));
        // Where `outer` goes back to would be behind all that somebody has read.
        let early = follow(BEHIND_THE_POP, STACK + 8, &[BACK]);
        assert_eq!(
            early,
            cut(2, Cut::OutsideTheStack),
            "nobody has read the rest"
        );
        // It would come back to the middle of a call.
        let nobody = follow(BEHIND_THE_POP, STACK + 8, &[BACK - 2, 0]);
        assert_eq!(nobody, cut(1, Cut::NoCallThere), "nobody has called it");
        // `outer`'s frame would begin where `inner`'s did.
        let back = follow(BEHIND_THE_POP, STACK, &[BACK, 0]);
        assert_eq!(back, cut(2, Cut::OutsideTheStack), "a stack that goes back");
        // Each trap came out of another one.
        let deep = follow(TRAP, 0, &[TRAP; 2 * MOST_CALLS]);
        assert_eq!(deep, cut(MOST_CALLS, Cut::TooDeep), "it goes on and on");
    }
    /// Only the first function's frame ends where the stack does, and only there a 0 says that nobody has called it. A stack that somebody has
    /// written zeros over isn't whole.
    #[test]
    fn a_zero_is_the_beginning_only_at_the_very_end() {
        let follow = |words: &[u64]| {
            let bytes = words.iter().flat_map(bytes_of).copied().collect();
            let copy = StackCopy { from: STACK, bytes };
            let found = unwind().follow(&registers(BEHIND_THE_POP, STACK + 8), &copy);
            (found.calls.len(), found.end)
        };
        assert_eq!(follow(&[0]), (1, StackEnd::Whole), "it is the first");
        assert_eq!(follow(&[BACK, 0]), (2, StackEnd::Whole), "`outer` is");
        let cut = StackEnd::Cut(Cut::NoCallThere);
        assert_eq!(follow(&[0, 0]), (1, cut), "there is more behind it");
        let mut long = [0; 512];
        long[0] = BACK;
        assert_eq!(follow(&long), (2, cut), "there is more behind it");
    }
    /// `outer`'s frame would begin in the middle of a word.
    #[test]
    fn a_stack_pointer_is_aligned() {
        // The word there leads back to `outer`, as a real one would.
        let mut bytes = vec![0; 32];
        bytes[..8].copy_from_slice(bytes_of(&BACK));
        bytes[12..20].copy_from_slice(bytes_of(&BACK));
        let copy = StackCopy { from: STACK, bytes };
        let found = unwind().follow(&registers(BEHIND_THE_POP, STACK + 12), &copy);
        let end = StackEnd::Cut(Cut::OutsideTheStack);
        assert_eq!((found.calls.len(), found.end), (2, end), "half a word");
    }
    /// Intel's manual, volume 2, table A-6: what FF does stands in the byte behind it.
    #[test]
    fn only_a_call_is_a_call() {
        let through = |does: u8| [0xff, 0xc0 | does << 3];
        let calls = (0..8).filter(|does| calls_through(&through(*does)));
        assert!(calls.eq([2]), "which of them are calls");
    }
    /// Arm's manual, C6.2, and AAPCS64, 6.1.1.
    #[test]
    fn arm64_has_its_own_calls_and_registers() {
        const BL: u32 = 0x9400_0010;
        const BLR_X16: u32 = 0xd63f_0200;
        const RET: u32 = 0xd65f_03c0;
        let bytes = [BL, BLR_X16, RET].iter().flat_map(bytes_of).copied();
        let bytes = bytes.collect();
        let arm = Unwind {
            machine: Machine::AARCH64,
            code: vec![Code { from: CODE, bytes }],
            ..Unwind::without_tables()
        };
        let called = [4, 8, 12].map(|skip| arm.has_a_call_before(CODE + skip));
        assert_eq!(called, [true, true, false], "BL, BLR and RET");
        let back = (0..=31).filter(|number| arm.is_given_back(Register(*number)));
        assert!(back.eq(19..=29), "what a function gives back");
    }
    /// A Mac doesn't say that a CPU sleeps. It stands at the instruction, or behind it once the interrupt has come. Arm's manual, C6.2.
    #[test]
    fn only_arm64_waits_for_an_interrupt_in_plain_sight() {
        let code = [0xd503_207f_u32, 0xd503_201f, 0xd503_201f];
        let sleeps = |machine| {
            let bytes = code.iter().flat_map(bytes_of).copied().collect();
            let unwind = Unwind {
                machine,
                code: vec![Code { from: CODE, bytes }],
                ..Unwind::without_tables()
            };
            [0, 4, 8].map(|skip| unwind.waits_for_an_interrupt(KernelVa(CODE + skip)))
        };
        let wanted = [true, true, false];
        assert_eq!(sleeps(Machine::AARCH64), wanted, "WFI and two NOPs");
        assert_eq!(sleeps(Machine::X86_64), [false; 3], "KVM says it there");
    }
    /// A trap out of the kernel goes on with whoever ran there. One out of a program is the first thing in the kernel, and nobody can read
    /// that one's stack.
    #[test]
    fn a_trap_out_of_a_program_begins_a_stack() {
        let follow = |came_from| {
            let at = registers(TRAP, STACK + 8);
            let found = unwind().follow(&at, &stack([came_from, 0]));
            (found.calls.len(), found.end)
        };
        assert_eq!(follow(0x40_1000), (1, StackEnd::Whole), "out of a program");
        assert_eq!(follow(OUTER), (2, StackEnd::Whole), "out of the kernel");
    }
}
