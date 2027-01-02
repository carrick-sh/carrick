//! The calls that go through a pointer: whom they may reach.
//!
//! A file goes through one to the tree that it is in, and a wait through one to what its caller wants done. Without those, names, links and
//! writes would stay out of what [`ways`](crate::ways) adds up (#6012).
//!
//! rustc makes a table for each type behind a `dyn`: how it goes, its size, its alignment, and then its functions. The kernel is linked to
//! one place, so the file has their addresses as they are. Such a call takes one of them out of the table: its place there is in the code,
//! and which table it is, isn't. So whoever follows them takes every table that could be meant.
//!
//! This reads arm64 only, where each instruction is a word. Arm DDI 0487, C4.1 and C6.2, has all of them.
use carrick_wire::{Cursor, wrong};
use std::{
    array,
    collections::{BTreeMap, BTreeSet},
    iter,
};

/// Behind how it goes, its size and its alignment.
pub const FIRST_FUNCTION: usize = 3;
const ALIGNMENT: u64 = 16;
/// An object with a count has its pool in the word behind that: `carrick_mem::ref_::Inner`. The count is 16 bytes behind the object's beginning, but the
/// compiler may have another address at hand, and then it's further.
const COUNT: u64 = 16;
const WORD: u64 = 8;

/// One type's functions behind a `dyn`.
pub struct Table {
    /// Each at its place. 0 where there is none.
    pub places: Vec<u64>,
}
/// What is in the file, by its address.
pub struct Contents<'a>(Vec<(u64, &'a [u8])>);
impl<'a> Contents<'a> {
    pub fn new(all: Vec<(u64, &'a [u8])>) -> Contents<'a> {
        Contents(all)
    }
    fn word(&self, at: u64) -> Option<u64> {
        self.0.iter().find_map(|(begin, bytes)| {
            let into = at.checked_sub(*begin)?.try_into().ok()?;
            Cursor::starting(bytes, into)?.take()
        })
    }
    /// All that look like one: how it goes, if anybody has to know, a size that its alignment divides, and functions.
    pub fn tables(&self, is_function: impl Fn(u64) -> bool) -> BTreeMap<u64, Table> {
        const LARGEST: u64 = 1 << 20;
        let mut tables = BTreeMap::new();
        for (begin, bytes) in &self.0 {
            let mut left = Cursor::new(bytes);
            let words: Vec<u64> = iter::from_fn(|| left.take()).collect();
            let mut from = 0;
            while let Some(&[goes, size, align, first]) =
                words.get(from..).and_then(|left| left.first_chunk())
            {
                let is_one = (goes == 0 || is_function(goes))
                    && size < LARGEST
                    && align.is_power_of_two()
                    && size.is_multiple_of(align)
                    && is_function(first);
                if !is_one {
                    from += 1;
                    continue;
                }
                let places = words.iter().skip(from + FIRST_FUNCTION);
                let places = places.take_while(|at| is_function(**at)).copied();
                let places: Vec<_> = iter::repeat_n(0, FIRST_FUNCTION).chain(places).collect();
                let next = from + places.len();
                tables.insert(begin + from as u64 * 8, Table { places });
                from = next
            }
        }
        tables
    }
}

/// Whose table it is. In doubt it's a loan: then a call may lead to the most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Whose {
    /// That of a closure that somebody above lends.
    Lent,
    /// What the table is about lies behind a count, in a `Ref<dyn …>`: the call asks for its alignment first, to find where it begins. A
    /// closure that somebody lends has none.
    ARef,
    /// It's no table, but the pool of an object whose count has just gone down. That was the last `Ref`, and the call buries the object.
    APool,
    /// It's no table, but a struct with functions in it, such as what the scheduler does for the rest of the kernel. Its first argument is a part
    /// of something that the code has at hand. What a `dyn` is about always comes as it was, from beside its table.
    AStruct,
}
/// A call whose function comes out of a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Through {
    /// Which of the table's words.
    pub place: usize,
    pub whose: Whose,
    pub instead: bool,
}
/// What the code of one function does with pointers.
#[derive(Default)]
pub struct Pointers {
    /// A function whose address is in the file. It may also be the last thing that this one does.
    pub calls: BTreeSet<(u64, bool)>,
    pub through: BTreeSet<Through>,
    /// Every address that it makes. Some are those of tables, and then whoever it calls may get that one.
    pub makes: BTreeSet<u64>,
}
/// What is in a register. Each has a number of its own, and a copy has the same.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Value {
    number: usize,
    is: Is,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Is {
    #[default]
    Anything,
    /// This address or number.
    Known(u64),
    /// It has been read so far behind the value with this number.
    Read(usize, u64),
    /// The address so far behind it.
    Behind(usize, u64),
}
struct Registers<'a> {
    file: &'a Contents<'a>,
    all: [Value; 32],
    /// What it keeps on its stack, by the distance.
    kept: BTreeMap<u64, Value>,
    /// The next value's number. It goes by the instruction that makes the value, so it's the same one in each round.
    next: usize,
    /// Those whose alignment somebody has read.
    counted: BTreeSet<usize>,
    /// Those whose count has gone up or down, and how far behind them that is. And the pools of these.
    let_go: BTreeSet<(usize, u64)>,
    pools: BTreeSet<usize>,
}
const SP: usize = 31;
/// So many values may one instruction make.
const AT_ONCE: usize = 2;
impl Registers<'_> {
    fn get(&self, register: usize) -> Value {
        self.all.get(register).copied().unwrap_or_default()
    }
    fn put(&mut self, register: usize, value: Value) {
        if register != SP
            && let Some(one) = self.all.get_mut(register)
        {
            *one = value
        }
    }
    fn new_one(&mut self, is: Is) -> Value {
        let number = self.next;
        self.next += 1;
        Value { number, is }
    }
    fn set(&mut self, register: usize, is: Is) {
        let value = self.new_one(is);
        self.put(register, value)
    }
    /// Somebody who was called is back, and its answer is in the first two. Nobody reads what it has left in the others, so these may keep what
    /// they had: a jump over the call finds them as they were.
    fn has_called(&mut self) {
        if !wrong!(ACallGivesNothingBack) {
            self.set(0, Is::Anything);
            self.set(1, Is::Anything)
        }
    }
    /// What is so far behind the address in this register.
    fn read(&mut self, base: usize, far: u64) -> Value {
        if base == SP {
            let kept = self.kept.get(&far).copied();
            return kept.unwrap_or_else(|| self.new_one(Is::Anything));
        }
        let from = self.get(base);
        if let Is::Known(at) = from.is {
            let word = self.file.word(at.wrapping_add(far));
            return self.new_one(word.map_or(Is::Anything, Is::Known));
        }
        if far == ALIGNMENT {
            self.counted.insert(from.number);
        }
        let value = self.new_one(Is::Read(from.number, far));
        let count = far.checked_sub(WORD);
        if count.is_some_and(|count| self.let_go.contains(&(from.number, count))) {
            self.pools.insert(value.number);
        }
        value
    }
    fn keeps(&mut self, register: usize, base: usize, far: u64) {
        if base == SP {
            let value = self.get(register);
            self.kept.insert(far, value);
        }
    }
}
fn bits(word: u32, from: u32, len: u32) -> u32 {
    (word >> from) & !(u32::MAX << len)
}
/// A register's number in these five bits.
fn register(word: u32, from: u32) -> usize {
    bits(word, from, 5) as usize
}
/// A number with a sign, in the lowest `len` bits.
fn signed(number: u32, len: u32) -> i64 {
    let up = u32::BITS - len;
    i64::from((number << up).cast_signed() >> up)
}

/// Where a jump leads, if this instruction is one. Arm DDI 0487, C4.1.65: with a condition, on a register, on one bit of it, and always.
///
/// Bare: an instruction, and how many of them it goes on.
fn jumps(word: u32) -> Option<i64> {
    match (bits(word, 24, 8), bits(word, 25, 6), bits(word, 26, 6)) {
        (0x54, ..) | (_, 0b01_1010, _) => Some(signed(bits(word, 5, 19), 19)),
        (_, 0b01_1011, _) => Some(signed(bits(word, 5, 14), 14)),
        (_, _, 0b00_0101) => Some(signed(bits(word, 0, 26), 26)),
        _ => None,
    }
}
/// Whether nobody comes from this instruction to the one behind it: `b`, `br` and `ret`.
fn leads_away(word: u32) -> bool {
    bits(word, 26, 6) == 0b00_0101
        || word & 0xffdf_fc1f == 0xd61f_0000 && bits(word, 21, 1) == 0
        || word & 0xffff_fc1f == 0xd65f_0000
}

/// What a jump takes along: the registers, and what is kept on the stack.
type Along = ([Value; 32], BTreeMap<u64, Value>);

/// It goes through the code from its first instruction to its last, twice. Behind one that always leads away, the registers have what they had at the first
/// jump that leads there. That may be one from further down, as in a loop, and only the second round knows of those.
///
/// Where several ways meet, it takes one of them. So it may still take a register for what another way through the function has put there. Mostly that gives a
/// call too many. But a wrong register may also pass for a [pool](Whose::APool) or a [struct](Whose::AStruct), which lead to less than a loan. Then it's one too
/// few.
pub fn in_arm64(at: u64, code: &[u8], file: &Contents<'_>) -> Pointers {
    // What its caller has put there: each something of its own.
    let begin = array::from_fn(|number| Value {
        number,
        is: Is::Anything,
    });
    let mut registers = Registers {
        file,
        all: begin,
        kept: BTreeMap::new(),
        next: 0,
        counted: BTreeSet::new(),
        let_go: BTreeSet::new(),
        pools: BTreeSet::new(),
    };
    let mut from_below = BTreeMap::new();
    goes_through(at, code, &mut registers, &mut from_below);
    if wrong!(NobodyJumpsBack) {
        from_below.clear()
    }
    (registers.all, registers.kept) = (begin, BTreeMap::new());
    goes_through(at, code, &mut registers, &mut from_below)
}
/// One round. It adds the jumps that lead back to `from_below`, for the next one.
fn goes_through(
    at: u64,
    code: &[u8],
    registers: &mut Registers<'_>,
    from_below: &mut BTreeMap<u64, Along>,
) -> Pointers {
    let mut found = Pointers::default();
    let mut through = Vec::new();
    // What the registers have where somebody jumps to, and it hasn't come there yet.
    let mut from_above: BTreeMap<u64, Along> = BTreeMap::new();
    let mut led_away = false;
    let mut left = Cursor::new(code);
    let words = iter::from_fn(|| left.take::<u32>());
    for (n, word) in words.enumerate() {
        let here = at.wrapping_add(n as u64 * 4);
        registers.next = registers.all.len() + n * AT_ONCE;
        let (to, base, other) = (register(word, 0), register(word, 5), register(word, 10));
        let above = from_above.remove(&here);
        if led_away
            && !wrong!(AJumpChangesNothing)
            && let Some(came) = above.or_else(|| from_below.get(&here).cloned())
        {
            (registers.all, registers.kept) = came
        }
        led_away = leads_away(word);
        if let Some(far) = jumps(word) {
            let there = here.wrapping_add_signed(far.wrapping_mul(4));
            let jumps = if there > here {
                &mut from_above
            } else {
                &mut *from_below
            };
            jumps
                .entry(there)
                .or_insert_with(|| (registers.all, registers.kept.clone()));
            continue;
        }
        // blr and br
        if word & 0xffdf_fc1f == 0xd61f_0000 {
            let instead = bits(word, 21, 1) == 0;
            match registers.get(base).is {
                Is::Known(at) => {
                    found.calls.insert((at, instead));
                }
                Is::Read(table, far) => {
                    let of_a_part = matches!(registers.get(0).is, Is::Behind(_, 1..));
                    through.push((table, far, instead, of_a_part))
                }
                Is::Anything | Is::Behind(..) => {}
            }
            registers.has_called();
            continue;
        }
        // bl
        if bits(word, 26, 6) == 0b10_0101 {
            registers.has_called();
            continue;
        }
        // The others that go somewhere, and those for the system.
        if bits(word, 26, 3) == 0b101 {
            continue;
        }
        let pair = signed(bits(word, 15, 7), 7).wrapping_mul(8);
        match word >> 22 {
            // adr and adrp
            _ if bits(word, 24, 5) == 0b10000 => {
                let far = signed(bits(word, 5, 19) << 2 | bits(word, 29, 2), 21);
                let is_a_page = word >> 31 == 1;
                let at = if is_a_page {
                    (here & !0xfff).wrapping_add_signed(far << 12)
                } else {
                    here.wrapping_add_signed(far)
                };
                // adrp makes only the first half of an address, and an add brings the rest, even if that is 0. A table may lie at the page's beginning, and
                // whoever wants something else in that page doesn't lend it.
                if !is_a_page || wrong!(EveryPageIsATable) {
                    found.makes.insert(at);
                }
                registers.set(to, Is::Known(at))
            }
            // add, with a number
            how @ (0b10_0100_0100 | 0b10_0100_0101)
                if let Is::Known(at) = registers.get(base).is =>
            {
                let more = u64::from(bits(word, 10, 12)) << (12 * (how & 1));
                let at = at.wrapping_add(more);
                found.makes.insert(at);
                registers.set(to, Is::Known(at))
            }
            0b10_0100_0100 if base != SP => {
                let far = u64::from(bits(word, 10, 12));
                let from = registers.get(base).number;
                registers.set(to, Is::Behind(from, far))
            }
            // ldadd, 64 bits, in each order
            _ if word & 0xff20_fc00 == 0xf820_0000 => {
                if let Is::Behind(object, far) = registers.get(base).is
                    && (far == COUNT || !wrong!(ACountHasOnePlace))
                {
                    registers.let_go.insert((object, far));
                }
                registers.set(to, Is::Anything)
            }
            // ldr, 64 bits
            0b11_1110_0101 => {
                let value = registers.read(base, u64::from(bits(word, 10, 12)) * 8);
                registers.put(to, value)
            }
            // ldp, 64 bits
            0b10_1010_0101 if let Ok(far) = u64::try_from(pair) => {
                let both = [registers.read(base, far), registers.read(base, far + 8)];
                registers.put(to, both[0]);
                registers.put(other, both[1])
            }
            // str and stp, 64 bits
            0b11_1110_0100 => registers.keeps(to, base, u64::from(bits(word, 10, 12)) * 8),
            0b10_1010_0100 if let Ok(far) = u64::try_from(pair) => {
                registers.keeps(to, base, far);
                registers.keeps(other, base, far + 8)
            }
            // stp that moves its base, and a str that does, or whose distance is no multiple of 8
            0b10_1010_0110 | 0b10_1010_0010 => {}
            0b11_1110_0000 if bits(word, 21, 1) == 0 => {}
            // mov
            _ if word & 0xffe0_ffe0 == 0xaa00_03e0 => {
                let value = registers.get(register(word, 16));
                registers.put(to, value)
            }
            // Any other that reads from memory into a vector register, or writes from one.
            _ if bits(word, 25, 1) == 0 && bits(word, 27, 1) == 1 && bits(word, 26, 1) == 1 => {}
            // ldp in its other forms
            0b10_1010_0011 | 0b10_1010_0111 => {
                registers.set(to, Is::Anything);
                registers.set(other, Is::Anything)
            }
            _ => registers.set(to, Is::Anything),
        }
    }
    found.through = through
        .into_iter()
        .filter_map(|(table, far, instead, of_a_part)| {
            let place = usize::try_from(far / 8).ok()?;
            Some(Through {
                place,
                whose: if registers.pools.contains(&table) {
                    Whose::APool
                } else if registers.counted.contains(&table) {
                    Whose::ARef
                } else if of_a_part && !wrong!(AStructIsALoan) {
                    Whose::AStruct
                } else {
                    Whose::Lent
                },
                instead,
            })
        })
        .collect();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(words: &[impl carrick_wire::Record]) -> Vec<u8> {
        let all = words.iter().flat_map(carrick_wire::bytes_of);
        all.copied().collect()
    }
    /// A table at 0x3040, with two functions.
    fn data() -> Vec<u8> {
        let mut words = [0; 13];
        words[8..].copy_from_slice(&[0_u64, 24, 8, 0x5000, 0x5010]);
        bytes(&words)
    }
    #[test]
    fn a_table_is_found_by_how_it_looks() {
        let data = data();
        let file = Contents::new(vec![(0x3000, &data)]);
        let tables = file.tables(|at| [0x5000, 0x5010].contains(&at));
        let found: Vec<_> = tables.iter().map(|(at, its)| (*at, &*its.places)).collect();
        assert_eq!(found, [(0x3040, &[0, 0, 0, 0x5000, 0x5010][..])]);
    }
    #[test]
    fn a_register_is_followed_to_its_call() {
        let data = data();
        let file = Contents::new(vec![(0x3000, &data)]);
        let code = [
            // adrp x8, 0x3000; add x8, x8, #0x40; ldr x9, [x8, #24]; blr x9
            0xd000_0008_u32,
            0x9101_0108,
            0xf940_0d09,
            0xd63f_0120,
            // ldr x10, [x0, #120]; ldr x9, [x0, #16]; blr x10
            0xf940_3c0a,
            0xf940_0809,
            0xd63f_0140,
            // ldp x0, x9, [x3, #16]; blr x9
            0xa941_2460,
            0xd63f_0120,
            // ldr x10, [x1, #32]; str x10, [sp, #8]; mov x10, x2; blr x10; ldr x11, [sp, #8]; br x11
            0xf940_102a,
            0xf900_07ea,
            0xaa02_03ea,
            0xd63f_0140,
            0xf940_07eb,
            0xd61f_0160,
        ];
        let found = in_arm64(0x1000, &bytes(&code), &file);
        assert_eq!(
            found.calls,
            BTreeSet::from([(0x5000, false)]),
            "it's in the file"
        );
        assert!(found.makes.contains(&0x3040), "the table's address");
        assert!(!found.makes.contains(&0x3000), "only its page");
        let all = [
            through(3, Whose::ARef, false),
            through(4, Whose::Lent, true),
            through(15, Whose::ARef, false),
        ];
        assert_eq!(found.through, BTreeSet::from(all));
    }
    #[test]
    fn a_table_at_the_beginning_of_a_page_is_made_too() {
        let file = Contents::new(Vec::new());
        // adrp x8, 0x3000; add x8, x8, #0
        let code = [0xd000_0008_u32, 0x9100_0108];
        let found = in_arm64(0x1000, &bytes(&code), &file);
        assert_eq!(found.makes, BTreeSet::from([0x3000]));
    }
    fn through(place: usize, whose: Whose, instead: bool) -> Through {
        Through {
            place,
            whose,
            instead,
        }
    }
    #[test]
    fn who_lets_go_of_an_object_calls_its_pool() {
        let file = Contents::new(Vec::new());
        // add x8, x0, #16; mov x9, #-1; ldaddl x9, x8, [x8]; ldr x8, [x0, #24]; ldr x8, [x8, #40]; blr x8
        let all = [
            0x9100_4008_u32,
            0x9280_0009,
            0xf869_0108,
            0xf940_0c08,
            0xf940_1508,
            0xd63f_0100,
        ];
        let found = in_arm64(0x1000, &bytes(&all), &file).through;
        let pool = through(5, Whose::APool, false);
        assert_eq!(found, BTreeSet::from([pool]), "its count went down");
        // Without the count it may be a closure that somebody lends.
        let found = in_arm64(0x1000, &bytes(&all[3..]), &file).through;
        let loan = through(5, Whose::Lent, false);
        assert_eq!(found, BTreeSet::from([loan]), "nobody has counted");
    }
    /// The compiler puts another way through the function between the count and what buries the object, and that one uses the register for
    /// something else.
    #[test]
    fn a_jump_takes_its_registers_along() {
        let file = Contents::new(Vec::new());
        let code = [
            // add x8, x20, #16; ldaddl x9, x8, [x8]; b.eq to the third from the end
            0x9100_4288_u32,
            0xf869_0108,
            0x5400_0060,
            // ldr x20, [x19, #24]; ret
            0xf940_0e74,
            0xd65f_03c0,
            // ldr x8, [x20, #24]; ldr x8, [x8, #40]; blr x8
            0xf940_0e88,
            0xf940_1508,
            0xd63f_0100,
        ];
        let found = in_arm64(0x1000, &bytes(&code), &file).through;
        let pool = through(5, Whose::APool, false);
        assert_eq!(
            found,
            BTreeSet::from([pool]),
            "its count went down before the jump"
        );
        // The other three jumps: cbz x0, tbz w0 #0, and b.
        for jump in [0xb400_0060, 0x3600_0060, 0x1400_0003] {
            let code = code.map(|word| if word == 0x5400_0060 { jump } else { word });
            let found = in_arm64(0x1000, &bytes(&code), &file).through;
            assert_eq!(found, BTreeSet::from([pool]), "{jump:#x}");
        }
    }
    #[test]
    fn a_jump_back_takes_them_along_too() {
        let file = Contents::new(Vec::new());
        // As in a loop over many of them: whatever buries one stands above the place where its count goes down.
        let code = [
            // b to the sixth
            0x1400_0005_u32,
            // ldr x8, [x20, #24]; ldr x8, [x8, #40]; blr x8; ret
            0xf940_0e88,
            0xf940_1508,
            0xd63f_0100,
            0xd65f_03c0,
            // ldr x20, [x19, #24]; add x8, x20, #16; ldaddl x9, x8, [x8]; b.eq to the second; ret
            0xf940_0e74,
            0x9100_4288,
            0xf869_0108,
            0x54ff_ff20,
            0xd65f_03c0,
        ];
        let found = in_arm64(0x1000, &bytes(&code), &file).through;
        let pool = through(5, Whose::APool, false);
        assert_eq!(found, BTreeSet::from([pool]), "the jump is further down");
    }
    #[test]
    fn a_pool_is_the_word_behind_a_count() {
        let file = Contents::new(Vec::new());
        // add x8, x20, #32; ldaddl x9, x8, [x8]; ldr x8, [x20, #40]; ldr x8, [x8, #40]; blr x8
        let code = [
            0x9100_8288_u32,
            0xf869_0108,
            0xf940_1688,
            0xf940_1508,
            0xd63f_0100,
        ];
        let found = in_arm64(0x1000, &bytes(&code), &file).through;
        let pool = through(5, Whose::APool, false);
        let what = "its object begins 16 bytes behind the register";
        assert_eq!(found, BTreeSet::from([pool]), "{what}");
    }
    #[test]
    fn what_is_done_with_a_part_is_no_closure() {
        let file = Contents::new(Vec::new());
        // ldr x8, [x29, #344]; add x0, x29, #0x68; ldr x8, [x8, #136]; blr x8
        let code = [0xf940_afa8_u32, 0x9101_a3a0, 0xf940_4508, 0xd63f_0100];
        let found = in_arm64(0x1000, &bytes(&code), &file).through;
        let its = through(17, Whose::AStruct, false);
        assert_eq!(found, BTreeSet::from([its]), "a part of what it has");
    }
    #[test]
    fn what_a_call_gives_back_is_something_new() {
        let data = data();
        let file = Contents::new(vec![(0x3000, &data)]);
        let code = [
            // adrp x1, 0x3000; add x1, x1, #0x40; add x0, x20, #0x48; bl; ldr x8, [x1, #24]; blr x8
            0xd000_0001_u32,
            0x9101_0021,
            0x9101_2280,
            0x9400_0001,
            0xf940_0c28,
            0xd63f_0100,
        ];
        let found = in_arm64(0x1000, &bytes(&code), &file);
        let loan = through(3, Whose::Lent, false);
        assert_eq!(
            found.through,
            BTreeSet::from([loan]),
            "a closure that it got"
        );
        assert!(found.calls.is_empty(), "the table from before is gone");
    }
}
