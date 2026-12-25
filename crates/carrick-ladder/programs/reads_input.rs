#![no_std]
#![no_main]

//! read(2), readv(2), poll(2) and fstat(2) for an input that comes through a pipe: what is there comes at once, nothing is lost,
//! doubled or moved, whoever reads it, and the end is there again and again.
//!
//! It wants 200,000 bytes on its descriptor 0, and then the end: more than any pipe holds, so somebody has to go on giving while it
//! reads. Each byte is its place modulo 251. Without an input it says so.
//!
//! How much one `read` gets is for the kernel to say, as long as it's something. So nobody prints that where it isn't certain.

mod shared;
use shared::*;

const READV: u64 = number(19, 65);
const PPOLL: u64 = number(271, 73);
const POLLIN: u16 = 1;

const ALL: u64 = 200_000;
const ROUND: u64 = 251;
/// Of a mode: stat's `S_IFMT`.
const KIND: u32 = 0o170_000;
/// Where `struct stat` has the mode: stat(2) names the fields, and the CPU's ABI their places.
const MODE: usize = number(24, 16) as usize;

/// All that this program has in its `.bss`, so there is a hole behind it.
static mut PAGES: Memory<{ 16 * PAGE }> = Memory([0; 16 * PAGE]);

/// Asks for so many bytes, to this place.
fn read(to: u64, len: u64) -> i64 {
    call(READ, [0, to, len])
}
/// Does each byte follow the one before it, from this place in the input on?
fn follow(bytes: &[u8], from: u64) -> bool {
    let mut places = (from % ROUND..ROUND).chain((0..ROUND).cycle());
    bytes.iter().all(|&byte| places.next() == Some(byte.into()))
}
/// Reads until so many have come, and says whether they were those behind `from`.
fn exactly(into: &mut [u8], from: u64) -> bool {
    let mut come = 0;
    while come < into.len() {
        let rest = &mut into[come..];
        match must(read(rest.as_mut_ptr() as u64, rest.len() as u64)) {
            0 => break,
            more => come += more as usize,
        }
    }
    come == into.len() && follow(into, from)
}
/// Reads until the end. How many bytes that were, their sum, and whether those of each `read` belong together.
fn to_the_end(into: &mut [u8]) -> [i64; 3] {
    let (mut count, mut sum, mut together) = (0, 0, true);
    loop {
        let come = must(read(into.as_mut_ptr() as u64, into.len() as u64)) as usize;
        let Some(&first) = into[..come].first() else {
            return [count, sum, together.into()];
        };
        count += come as i64;
        sum += into[..come]
            .iter()
            .map(|&byte| i64::from(byte))
            .sum::<i64>();
        together &= follow(&into[..come], first.into());
    }
}
/// What `ppoll` says at once.
fn poll() {
    let mut asked = [0u32, POLLIN.into()];
    let at_once = [0u64; 2];
    let time = at_once.as_ptr() as u64;
    say(b"poll ", call(PPOLL, [asked.as_mut_ptr() as u64, 1, time]));
    say(b"  it says ", (asked[1] >> 16).into());
}

pub fn main(_: Start) {
    // SAFETY: nobody else has it.
    let memory = unsafe { &mut (*(&raw mut PAGES)).0 };
    let end = memory.as_ptr() as u64 + memory.len() as u64;

    let stat = &mut memory[..256];
    say(b"fstat ", call(FSTAT, [0, stat.as_mut_ptr() as u64]));
    let mode = u32::from_ne_bytes([stat[MODE], stat[MODE + 1], stat[MODE + 2], stat[MODE + 3]]);
    say(b"  a pipe ", i64::from(mode & KIND == 0o010_000));
    if mode & KIND != 0o010_000 {
        title(b"this program needs an input");
        exit(2)
    }

    title(b"- some at a time");
    let mut at = 0;
    let to = memory.as_mut_ptr() as u64;
    say(b"ten ", read(to, 10));
    say(b"  the first ones ", follow(&memory[..10], at).into());
    at += 10;
    // Whoever gave those ten has given more with them.
    poll();
    say(b"none ", read(to, 0));
    let mut two = ([OLD; 3], [OLD; 5]);
    let list = [two.0.as_mut_ptr() as u64, 3, two.1.as_mut_ptr() as u64, 5];
    say(b"into two ", call(READV, [0, list.as_ptr() as u64, 2]));
    say(b"  the first ", follow(&two.0, at).into());
    say(b"  the second ", follow(&two.1, at + 3).into());
    at += 8;

    title(b"- where nobody may write");
    say(b"nowhere ", read(NOWHERE, 4));
    say(b"the kernel's ", read(KERNELS, 4));
    say(b"for reading only ", read((&raw const READ_ONLY) as u64, 4));
    say(b"  changed ", changed_where_one_may_only_read());
    memory[..4].fill(OLD);
    say(b"one behind them ", read(to, 1));
    say(b"  it follows ", follow(&memory[..1], at).into());
    at += 1;
    let hole = memory.len();
    memory[hole - 4..hole].fill(OLD);
    let some = read(end - 4, 8);
    say(b"four and a hole ", some);
    say(b"  changed ", changed(&memory[hole - 4..hole]));
    if some > 0 {
        say(
            b"  they follow ",
            follow(&memory[hole - 4..][..some as usize], at).into(),
        );
        at += some as u64;
    }
    say(b"one behind them ", read(to, 1));
    say(b"  it follows ", follow(&memory[..1], at).into());
    at += 1;
    say(b"nobody writes there ", call(WRITE, [0, to, 1]));

    title(b"- a child reads, and then its parent");
    let child = fork();
    if child == 0 {
        exit(exactly(&mut memory[..1000], at).into())
    }
    ended(child, 1);
    at += 1000;
    say(b"the next ones ", exactly(&mut memory[..1000], at).into());
    at += 1000;

    title(b"- both at once, to the end");
    let pipe = Pipe::new();
    let child = fork();
    let its = to_the_end(&mut memory[..PAGE]);
    if child == 0 {
        let writer = pipe.writer();
        its.map(|number| writer.give(number));
        exit(0)
    }
    let reader = pipe.reader();
    let [count, sum, together] = its.map(|number| number + reader.take());
    reader.close();
    ended(child, 0);
    let rest = (at..ALL).map(|place| (place % ROUND) as i64);
    say(b"missing ", rest.clone().count() as i64 - count);
    say(b"  in their sum ", rest.sum::<i64>() - sum);
    say(b"in one piece each ", (together == 2).into());

    title(b"- at the end");
    say(b"read ", read(to, 1));
    say(b"again ", read(to, 1));
    say(b"none ", read(to, 0));
    say(b"nowhere ", read(NOWHERE, 1));
    say(b"the kernel's ", read(KERNELS, 1));
    poll();
}
