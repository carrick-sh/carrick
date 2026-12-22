//! The loader of `next` (`old.rs`, copied, with its fields made public) beside this pull request's.
#[path = "../old.rs"] mod old;
use carrick_machine::{GuestRam, KernelFile};
use carrick_wire::*;
use elf_review::*;
use std::{collections::BTreeMap, sync::Mutex, time::Instant};
const RAM: u64 = 4 << 30;
const LEN: u64 = 2 << 20;
static SEEN: Mutex<BTreeMap<String, (u64, String)>> = Mutex::new(BTreeMap::new());

fn put(f: &mut [u8], at: usize, len: usize, v: u64) { for i in 0..len { if let Some(b) = f.get_mut(at + i) { *b = (v >> (8 * i)) as u8 } } }
fn make(r: &mut Rng) -> Vec<u8> {
    let count = 1 + r.below(4) as usize;
    let note = bytes_of(&ElfNote::new(KernelNote { protocol: PROTOCOL, machine: 62, personalities: [PersonalityName::new("toy"); 4],
        registers: [RegisterValue { register: 3, _pad: 0, value: 9 }; 12] })).to_vec();
    let first = 64 + 56 * count;
    let mut f = vec![0; first + 24 + note.len() + 512];
    for b in &mut f[first..] { *b = r.next() as u8; }
    put(&mut f, 0, 8, 0x0001_0102_464c_457f);
    for (at, size, v) in [(16, 2, 2), (18, 2, 62), (20, 4, 1), (24, 8, RAM), (32, 8, 64), (54, 2, 56), (56, 2, count as u64)] { put(&mut f, at, size, v); }
    // Another's note first, sometimes.
    let lead = if r.one_in(2) { for (i, v) in [4, 8, 1].into_iter().enumerate() { put(&mut f, first + 4 * i, 4, v); } 24 } else { 0 };
    f[first + lead..][..note.len()].copy_from_slice(&note);
    let len = f.len() as u64;
    for i in 0..count {
        let (at, is_note) = (64 + 56 * i, i == 0 || r.one_in(6));
        let (offset, size) = if is_note { (first as u64, (lead + note.len()) as u64) } else { (first as u64 + r.below(400), r.below(300)) };
        let more = if r.one_in(3) { r.below(9000) } else { 0 };
        put(&mut f, at, 4, if is_note { 4 } else { 1 });
        for (plus, v) in [(8, offset), (24, RAM + r.below(LEN)), (32, size), (40, size + more)] { put(&mut f, at + plus, 8, v); }
    }
    for _ in 0..[0, 1, 1, 2, 3][r.below(5) as usize] {
        match r.below(3) {
            0 => { let at = 64 + 56 * r.below(count as u64) as usize; let (plus, size) = [(0, 4), (8, 8), (24, 8), (32, 8), (40, 8)][r.below(5) as usize]; let v = r.number(len); put(&mut f, at + plus, size, v); }
            1 => { let (at, size) = [(0, 4), (4, 1), (5, 1), (6, 1), (18, 2), (32, 8), (52, 2), (54, 2), (56, 2)][r.below(9) as usize]; let v = r.number(len); put(&mut f, at, size, v); }
            _ => { let v = if r.one_in(2) { r.number(300) } else { r.next() }; put(&mut f, first + 4 * r.below(80) as usize, 4, v); }
        }
    }
    if r.one_in(8) { f.truncate(r.below(len + 1) as usize); }
    f
}
/// The whole of RAM and the entry state, or the error.
fn outcome(load: Result<carrick_machine::EntryState, String>, ram: &GuestRam) -> Result<(u64, u64, Vec<(u32, u64)>, u64), String> {
    let e = load?;
    let mut copy = vec![0; LEN as usize];
    ram.bytes(Gpa(RAM), LEN).unwrap().copy_to(&mut copy);
    let sum = copy.chunks_exact(8).fold(0u64, |h, c| (h.rotate_left(5) ^ u64::from_le_bytes(c.try_into().unwrap())).wrapping_mul(0x517c_c1b7_2722_0a95));
    Ok((e.pc, e.record, e.registers.iter().map(|r| (r.register, r.value)).collect(), sum))
}
fn work(seed: u64, until: Instant) -> [u64; 4] {
    let (mut r, mut sum) = (Rng(seed), [0; 4]);
    let zero = [0; size_of::<BootRecord>()];
    let record: BootRecord = Cursor::new(&zero).take().unwrap();
    while Instant::now() < until {
        let f = make(&mut r);
        sum[0] += 1;
        let (new, was) = (KernelFile::parse(&f, carrick_machine::Machine(62)), old::KernelFile::parse(&f, 62));
        let key = match (new.as_ref(), was.as_ref()) {
            (Ok(_), Ok(_)) => {
                sum[1] += 1;
                let ram = || GuestRam::new(Gpa(RAM), LEN).unwrap();
                let (a, b) = (ram(), ram());
                let new = outcome(new.unwrap().load(&a, record).map_err(|e| format!("{e:?}")), &a);
                let was = outcome(was.unwrap().load(&b, record).map_err(|e| format!("{e:?}")), &b);
                assert_eq!(new, was, "loaded otherwise: {f:x?}");
                sum[2] += u64::from(new.is_ok());
                continue;
            }
            (n, w) => format!("next: {:<48} here: {:?}", w.map_or_else(|e| format!("{e:?}"), |_| "accepts".into()).split(" {").next().unwrap(),
                n.map_or_else(|e| format!("{e:?}"), |_| "accepts".into()).split(" {").next().unwrap()),
        };
        // The two differences there may be in what is accepted, and no others.
        let n = |at: usize, len: usize| f[at..at + len].iter().rev().fold(0u64, |n, b| n << 8 | u64::from(*b));
        if was.is_ok() && new.is_err() { assert_ne!(n(54, 2), 56, "refused, and its headers have the usual size: {f:x?}"); }
        if let (Ok(new), Err(_)) = (&new, &was) {
            let far = (0..n(56, 2) as usize).map(|i| 64.max(n(32, 8) as usize) + 56 * i).any(|h| n(h, 4) == 1 && n(h + 32, 8) == 0 && n(h + 8, 8) > f.len() as u64);
            assert!(far, "accepted, and no empty segment lies past the end: {f:x?}");
            let ram = GuestRam::new(Gpa(RAM), LEN).unwrap();
            let _ = new.load(&ram, record);
        }
        let head = |f: &[u8]| format!("{:02x?}", &f[..f.len().min(64 + 56 * 4)]);
        SEEN.lock().unwrap().entry(key).or_insert_with(|| (0, head(&f))).0 += 1;
    }
    sum
}
fn main() {
    let [files, both, loaded, _] = spread(work);
    println!("{files} files, both accept {both}, loaded into RAM {loaded}, always the same bytes");
    for (key, (count, example)) in SEEN.lock().unwrap().iter() {
        println!("{count:>9}  {key}");
        if key.contains("accepts") { println!("           {example}"); }
    }
}
