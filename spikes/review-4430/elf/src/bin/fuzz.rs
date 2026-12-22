//! `carrick-elf` beside a second statement of what is in a file, in 128-bit sums and by plain indexing.
use carrick_elf::*;
use elf_review::*;
use std::time::Instant;

fn n(f: &[u8], at: usize, len: usize) -> u64 { f[at..at + len].iter().rev().fold(0, |n, b| n << 8 | u64::from(*b)) }
fn put(f: &mut [u8], at: usize, len: usize, v: u64) { for i in 0..len { if let Some(b) = f.get_mut(at + i) { *b = (v >> (8 * i)) as u8 } } }

/// What the reader should say. `Err` is the name of the error.
fn want(f: &[u8], ours: u16) -> Result<Vec<usize>, &'static str> {
    if f.len() < 64 { return Err("TooShort"); }
    if f[..6] != *b"\x7fELF\x02\x01" { return Err("NotElf64"); }
    if n(f, 18, 2) != u64::from(ours) { return Err("AnotherMachine"); }
    let (first, size, count) = (n(f, 32, 8), n(f, 54, 2), n(f, 56, 2));
    if count == 0 { return Ok(vec![]); }
    let end = u128::from(first) + 56 * u128::from(count);
    if count == 0xffff || size != 56 || end > f.len() as u128 { return Err("BadSegments"); }
    Ok((0..count as usize).map(|i| first as usize + 56 * i).collect())
}
fn want_notes(b: &[u8]) -> Vec<(usize, usize, u32, usize, usize)> {
    let (mut at, mut out) = (0usize, vec![]);
    loop {
        if at + 12 > b.len() { return out; }
        let (ol, cl, kind) = (n(b, at, 4), n(b, at + 4, 4), n(b, at + 8, 4) as u32);
        let owner = at as u128 + 12;
        let contents = (owner + u128::from(ol)).div_ceil(4) * 4;
        let end = contents + u128::from(cl);
        if end > b.len() as u128 { return out; }
        out.push((owner as usize, ol as usize, kind, contents as usize, cl as usize));
        at = (end.div_ceil(4) * 4) as usize;
        if at > b.len() { return out; }
    }
}
fn check(f: &[u8], ours: u16) -> (bool, u64) {
    let got = Elf::parse(f, Machine(ours));
    let want = want(f, ours);
    let elf = match (&got, &want) {
        (Ok(elf), Ok(_)) => elf,
        (Err(e), Err(w)) => { assert!(format!("{e:?}").starts_with(w), "{e:?} {w}"); return (false, 0); }
        _ => panic!("{:?} but {want:?}: {f:x?}", got.err()),
    };
    let (want, segments) = (want.unwrap(), elf.segments().collect::<Vec<_>>());
    assert_eq!(want.len(), segments.len());
    let (h, mut notes) = (elf.header(), 0);
    let fields = [(h.kind.0.into(), 16, 2), (h.machine.0.into(), 18, 2), (h.version.into(), 20, 4), (h.entry.0, 24, 8), (h.segments.0, 32, 8),
        (h.sections.0, 40, 8), (h.flags.into(), 48, 4), (h.own_len.into(), 52, 2), (h.segment_len.into(), 54, 2), (h.segment_count.into(), 56, 2),
        (h.section_len.into(), 58, 2), (h.section_count.into(), 60, 2), (h.section_names.into(), 62, 2)];
    for (got, at, len) in fields { assert_eq!(got, n(f, at, len), "header at {at}"); }
    for (at, s) in want.into_iter().zip(segments) {
        let fields = [(u64::from(s.kind.0), 0, 4), (s.flags.0.into(), 4, 4), (s.offset.0, 8, 8), (s.address.0, 16, 8), (s.physical.0, 24, 8),
            (s.file_len, 32, 8), (s.memory_len, 40, 8), (s.align, 48, 8)];
        for (got, plus, len) in fields { assert_eq!(got, n(f, at + plus, len), "segment at {plus}"); }
        let end = u128::from(s.offset.0) + u128::from(s.file_len);
        let bytes = if s.file_len == 0 { Some(&[][..]) } else if end <= f.len() as u128 { Some(&f[s.offset.0 as usize..end as usize]) } else { None };
        assert_eq!(elf.contents(&s), bytes);
        let found = elf.notes(&s);
        assert_eq!(found.is_some(), bytes.is_some());
        if let (Some(found), Some(b)) = (found, bytes) {
            let found: Vec<_> = found.map(|x| (x.owner, x.kind, x.contents)).collect();
            let want: Vec<_> = want_notes(b).into_iter().map(|(o, ol, k, c, cl)| (&b[o..o + ol], k, &b[c..c + cl])).collect();
            notes += want.len() as u64;
            assert_eq!(found, want, "{b:x?}");
        }
    }
    (true, notes)
}
fn make(r: &mut Rng) -> Vec<u8> {
    let count = r.below(6);
    let len = 64 + 56 * count + r.below(300);
    let mut f: Vec<u8> = (0..len).map(|_| if r.one_in(3) { r.next() as u8 } else { r.below(16) as u8 }).collect();
    put(&mut f, 0, 8, 0x0001_0102_464c_457f);
    for (at, size, v) in [(16, 2, 2), (18, 2, 62), (20, 4, 1), (32, 8, 64), (54, 2, 56), (56, 2, count)] { put(&mut f, at, size, v); }
    for i in 0..count as usize {
        let (at, offset) = (64 + 56 * i, r.number(len));
        put(&mut f, at, 4, r.below(6));
        for word in 2..7 { let v = r.number(len); put(&mut f, at + 8 * (word - 1), 8, v); }
        put(&mut f, at + 8, 8, offset);
        // A chain of notes, most of them whole.
        if r.one_in(2) && offset < len {
            let l = r.below(len - offset + 1);
            put(&mut f, at + 32, 8, l);
            let mut p = offset as usize;
            for _ in 0..r.below(6) {
                let (o, c) = if r.one_in(12) { (r.number(len) as u32, r.number(len) as u32) } else { (r.below(9) as u32, r.below(9) as u32) };
                put(&mut f, p, 4, o.into()); put(&mut f, p + 4, 4, c.into());
                p = p.saturating_add(12 + (o as usize).next_multiple_of(4) + (c as usize).next_multiple_of(4));
            }
        }
    }
    for _ in 0..[0, 0, 0, 1, 1, 3][r.below(6) as usize] {
        let (at, size) = [(0, 4), (4, 1), (5, 1), (6, 1), (18, 2), (32, 8), (54, 2), (56, 2)][r.below(8) as usize];
        let v = r.number(len); put(&mut f, at, size, v);
    }
    if r.one_in(8) { f.truncate(r.below(len + 1) as usize); }
    f
}
fn main() {
    let real: Vec<Vec<u8>> = ["/bin/true", "/bin/bash", "/usr/lib/x86_64-linux-gnu/libc.so.6"].iter().filter_map(|p| std::fs::read(p).ok()).collect();
    for f in &real { assert!(check(f, 62).0); }
    let [files, good, notes, damaged] = spread(|seed, until| {
        let (mut r, mut sum) = (Rng(seed), [0; 4]);
        let mut real = std::fs::read("/bin/true").unwrap();
        while Instant::now() < until {
            for _ in 0..1000 {
                let (ok, notes) = check(&make(&mut r), 62);
                sum[0] += 1; sum[1] += u64::from(ok); sum[2] += notes;
            }
            for _ in 0..200 {
                let (at, v) = (r.below(1100) as usize, r.next() as u8);
                let (old, cut) = (real[at], if r.one_in(4) { r.below(2000) as usize } else { real.len() });
                real[at] = v; check(&real[..cut], 62); real[at] = old; sum[3] += 1;
            }
        }
        sum
    });
    println!("built {files}, read {good}, notes {notes}, damaged real {damaged}: all agree");
}
