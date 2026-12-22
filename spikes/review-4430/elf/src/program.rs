//! 1.5c's rules, as `SLICES.md`, the review of #4427 and its table want them, on top of `carrick-elf`.
//! Written for this review, to see whether the reader gives them everything they need.
use carrick_elf::*;
pub const X86_64: u32 = 62;
pub const AARCH64: u32 = 183;
const PAGE: u64 = 4096;
const LOWEST: u64 = 0x1_0000;
const END: u64 = (1 << 47) - PAGE;
#[derive(Clone, Copy, Debug)]
pub struct Rights { pub write: bool, pub execute: bool }
#[derive(Clone, Copy, Debug)]
pub struct Part<'a> { pub at: u64, pub bytes: &'a [u8], pub len: u64, pub rights: Rights }
#[derive(Debug)]
pub struct Program<'a>(Vec<Part<'a>>);
impl<'a> Program<'a> { pub fn segments(&self) -> impl Iterator<Item = &Part<'a>> { self.0.iter() } }
pub fn parse(file: &[u8], machine: u32) -> Result<Program<'_>, &'static str> {
    let elf = Elf::parse(file, Machine(machine as u16)).map_err(|_| "elf")?;
    let h = elf.header();
    if h.kind != FileKind::FIXED { return Err("kind") }
    if usize::from(h.segment_count) * size_of::<Segment>() > 65536 { return Err("headers") }
    if elf.segments().any(|s| [SegmentKind::DYNAMIC, SegmentKind::INTERPRETER].contains(&s.kind)) { return Err("dynamic") }
    let mut parts: Vec<Part<'_>> = vec![];
    for s in elf.segments().filter(|s| s.kind == SegmentKind::LOAD && s.memory_len != 0) {
        let end = s.address.0.checked_add(s.memory_len).ok_or("wraps")?;
        if s.address.0 < LOWEST || end > END { return Err("outside") }
        if s.file_len > s.memory_len { return Err("more in the file") }
        if s.address.0 % PAGE != s.offset.0 % PAGE { return Err("place in the page") }
        if parts.iter().any(|p| p.at < end && s.address.0 < p.at + p.len) { return Err("overlap") }
        let rights = Rights { write: s.flags.has(SegmentFlags::WRITE), execute: s.flags.has(SegmentFlags::EXECUTE) };
        parts.push(Part { at: s.address.0, bytes: elf.contents(&s).ok_or("not in the file")?, len: s.memory_len, rights });
        if parts.len() > 64 { return Err("too many") }
    }
    if !parts.iter().any(|p| p.rights.execute && (p.at..p.at + p.len).contains(&h.entry.0)) { return Err("entry") }
    Ok(Program(parts))
}
