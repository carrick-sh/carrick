//! Prints each file's header, segments and notes in one form. `readelf.py` makes the same from `readelf`.
use carrick_elf::*;
fn main() {
    for path in std::io::stdin().lines().map(Result::unwrap) {
        let Ok(f) = std::fs::read(&path) else { continue };
        println!("F {path}");
        let elf = match Elf::parse(&f, Machine::X86_64) {
            Ok(elf) => elf,
            Err(BadElf::AnotherMachine(m)) => match Elf::parse(&f, m) { Ok(e) => e, Err(e) => { println!("E {e:?}"); continue } },
            Err(e) => { println!("E {e:?}"); continue }
        };
        let h = elf.header();
        println!("H {:x} {} {} {} {}", h.entry.0, h.segments.0, h.sections.0, h.segment_len, h.segment_count);
        for s in elf.segments() {
            println!("S {:x} {:x} {:x} {:x} {:x} {:x} {:x}", s.offset.0, s.address.0, s.physical.0, s.file_len, s.memory_len, s.flags.0, s.align);
            if s.kind == SegmentKind::NOTE {
                for n in elf.notes(&s).into_iter().flatten() { println!("N {} {:x} {}", String::from_utf8_lossy(n.owner.strip_suffix(b"\0").unwrap_or(n.owner)), n.contents.len(), n.kind); }
            }
        }
    }
}
