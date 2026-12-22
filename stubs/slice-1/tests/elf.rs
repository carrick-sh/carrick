use carrick_elf::*; use carrick_wire::*;
fn main() {
    for (f, m) in [("/bin/true", Machine::X86_64), (concat!(env!("PWD"), "/t/hello-arm"), Machine::AARCH64)] {
        let file = std::fs::read(f).unwrap();
        let elf = Elf::parse(&file, m).unwrap();
        println!("{f}: kind {:?} entry {:?}", elf.header().kind, elf.header().entry);
        for s in elf.segments() { if s.kind == SegmentKind::LOAD { println!("  load {:#x} file {} memory {}", s.address.0, elf.contents(&s).unwrap().len(), s.memory_len) }
            if s.kind == SegmentKind::NOTE { for n in elf.notes(&s).unwrap() { println!("  note {:?} kind {} {} bytes", String::from_utf8_lossy(n.owner), n.kind, n.contents.len()) } } }
        // damaged at every byte: it must never panic
        let head = file[..file.len().min(1024)].to_vec();
        for i in 0..head.len() { for v in [0u8, 0xff, 0x80] { let mut d = head.clone(); d[i] = v; if let Ok(e) = Elf::parse(&d, m) { for s in e.segments() { let _ = e.contents(&s); if let Some(n) = e.notes(&s) { n.take(9).for_each(drop) } } } } }
        for n in 0..200 { let _ = Elf::parse(&file[..n], m).map(|e| e.segments().count()); }
    }
    let mut buffer = [0u8; 64]; let mut w = Writer::new(&mut buffer);
    w.put(&JobId(7)).unwrap(); w.text(c"hello").unwrap(); let n = w.len(); assert!(w.bytes(&[0; 60]).is_none()); assert_eq!(w.len(), n);
    let mut c = Cursor::new(&buffer); assert_eq!(c.take::<JobId>(), Some(JobId(7))); assert_eq!(c.text(), Some(c"hello")); assert!(c.bytes(usize::MAX).is_none() && c.align(16).is_some());
    let mut r = [0u8; 9]; let racy = Racy::of(&mut r); racy.write(1, &0x1122334455667788u64).unwrap(); assert_eq!(racy.read::<u64>(1), Some(0x1122334455667788)); assert!(racy.read::<u64>(2).is_none());
    println!("ok");
}
