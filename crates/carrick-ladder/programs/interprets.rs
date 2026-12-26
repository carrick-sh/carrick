#![no_std]
#![no_main]

//! Says how it was started, and ends with 7. Scripts want it as their interpreter, and so do programs: execve(2), elf(5). Then the
//! kernel tells it about the program that it stands for, and it looks at that one's parts in memory.

mod shared;
mod shared_files;
use shared::*;

const PRCTL_GET_NAME: u64 = 16;
/// getauxval(3)
const AT_PHDR: u64 = 3;
const AT_PHNUM: u64 = 5;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_EXECFN: u64 = 31;

/// elf(5), `Elf64_Phdr`.
#[repr(C)]
struct Part {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    _physical: u64,
    file: u64,
    memory: u64,
    align: u64,
}
const PT_LOAD: u32 = 1;

/// The words, a text and a newline, as far as they fit into a line.
fn say_text(words: &[u8], text: &[u8]) {
    let mut line = [0; 100];
    let text = &text[..text.len().min(line.len() - words.len())];
    line[..words.len()].copy_from_slice(words);
    line[words.len()..][..text.len()].copy_from_slice(text);
    title(&line[..words.len() + text.len()]);
    if text.len() > 60 {
        say(b"    its length ", text.len() as i64)
    }
}

fn main(start: Start) {
    for argument in start.arguments() {
        say_text(b"argument ", argument.to_bytes());
        say(b"  bytes ", argument.count_bytes() as i64);
    }
    for text in start.arguments().behind() {
        say_text(b"environment ", text.to_bytes());
    }
    let path = start.about(AT_EXECFN).unwrap_or(0);
    // SAFETY: the kernel has left a text with a zero at its end there, or it has said nothing.
    let path = (path != 0).then(|| unsafe { core::ffi::CStr::from_ptr(path as *const _) });
    say_text(
        b"started as ",
        path.map_or(b"nothing", |path| path.to_bytes()),
    );
    let mut name = [0u8; 16];
    must(call(PRCTL, [PRCTL_GET_NAME, name.as_mut_ptr() as u64]));
    let len = name.iter().take_while(|byte| **byte != 0).count();
    say_text(b"its process is called ", &name[..len]);

    let entry = start.about(AT_ENTRY).unwrap_or(0);
    let own = main as fn(Start) as usize as u64;
    if entry.abs_diff(own) < 1 << 20 {
        exit(7);
    }
    title(b"it stands for another program");
    let head = start.about(AT_PHDR).unwrap_or(0);
    // The segments lie right behind the first 64 bytes of the file, and those are at the beginning of a page.
    let at = head - 64;
    say(
        b"  it is where its file wants it ",
        (at == 0x1000_0000).into(),
    );
    say(
        b"  its first instruction is there and so much further ",
        (entry - at) as i64,
    );
    say(
        b"  this one was moved by ",
        start.about(AT_BASE).unwrap_or(1) as i64,
    );
    let count = start.about(AT_PHNUM).unwrap_or(0);
    for which in 0..count {
        // SAFETY: the kernel says that so many are there, and nobody changes them.
        let part = unsafe { &*(head as *const Part).add(which as usize) };
        if part.kind != PT_LOAD || part.offset == 0 {
            continue;
        }
        // Where it was moved to, if it was.
        let from = at + part.offset;
        say(b"  its last part has rights ", part.flags.into());
        say(b"    bytes in the file ", part.file as i64);
        say(b"    bytes in memory ", part.memory as i64);
        for (words, place) in [
            (&b"    its first byte "[..], from),
            (b"    its last byte from the file ", from + part.file - 1),
            (b"    the one behind that ", from + part.file),
            (b"    the last one in that page ", from + PAGE as u64 - 1),
            (b"    the first one of the next page ", from + PAGE as u64),
            (
                b"    the last one of that page ",
                from + 2 * PAGE as u64 - 1,
            ),
            (b"    the one behind that page ", from + 2 * PAGE as u64),
        ] {
            say(words, byte_at(place));
        }
    }
    exit(7)
}
/// The byte that is there, or -14 (EFAULT) if there is nothing that one may read.
fn byte_at(place: u64) -> i64 {
    let pipe = Pipe::new();
    let answer = pipe.offer(place);
    if answer != 1 {
        return answer;
    }
    // SAFETY: the kernel has just read there, and nobody else changes it.
    unsafe { (place as *const u8).read_volatile() }.into()
}
