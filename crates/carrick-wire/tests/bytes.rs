//! Tests for typed byte records, `Cursor`, `Writer`, and `Racy::read`/`write`.
use carrick_wire::{
    BootRecord, Cursor, JobId, KernelNote, Offer, PROTOCOL, PersonalityName, Racy, RegisterValue,
    Writer, bytes_of, index, low_byte, low_half, record,
};
use std::{
    cell::UnsafeCell,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering::Relaxed},
    thread,
};

record! {
    #[derive(Default)]
    struct Header {
        tag: u16,
        flags: u16,
        len: u32,
        addr: u64,
    }
}
record! {
    struct Pair {
        a: u32,
        b: u32,
    }
}
record! {
    struct Offset(pub u64);
}

#[repr(align(8))]
struct Aligned([u8; 64]);

#[test]
fn a_cursor_never_passes_the_end() {
    let data = [1u8, 2, 3, 4, b'h', b'i', 0, 9, 10, 11];
    for len in 0..=data.len() {
        let mut cur = Cursor::new(&data[..len]);
        assert_eq!(cur.bytes(len + 1), None);
        assert_eq!(cur.bytes(usize::MAX), None);
        assert_eq!(cur.align(0), None);
        if len > 0 {
            let mut moved = Cursor::starting(&data[..len], 1).unwrap();
            assert_eq!(moved.align(usize::MAX), None);
        }
        assert_eq!(cur.rest(), &data[..len]);
    }

    assert!(Cursor::starting(&data, data.len()).unwrap().is_empty());
    assert!(Cursor::starting(&data, data.len() + 1).is_none());
    assert!(Cursor::starting(&data, usize::MAX).is_none());

    // String without NUL fails without advancing.
    let no_nul = b"abc";
    let mut cur = Cursor::new(no_nul);
    assert_eq!(cur.text(), None);
    assert_eq!(cur.rest(), no_nul);

    // Reading text, aligning, and finishing.
    let mut cur = Cursor::starting(&data, 4).unwrap();
    assert_eq!(cur.text(), Some(c"hi"));
    assert_eq!(cur.align(4), Some(()));
    assert_eq!(cur.rest(), &[10, 11]);
    assert_eq!(cur.bytes(1), Some(&[10][..]));
    assert_eq!(cur.align(4), None);
    assert_eq!(cur.rest(), &[11]);
    assert_eq!(cur.bytes(1), Some(&[11][..]));
    assert!(cur.is_empty());
}

#[test]
fn what_doesnt_fit_doesnt_move_it() {
    let mut buf = [0xaau8; 6];
    let mut w = Writer::new(&mut buf);
    assert!(w.is_empty());
    assert_eq!(w.put(&0x1122_3344_5566_7788u64), None);
    assert_eq!(w.len(), 0);
    assert!(w.is_empty());
    assert_eq!(w.bytes(&[1, 2, 3, 4, 5, 6, 7]), None);
    assert_eq!(w.len(), 0);
    assert_eq!(w.text(c"abcdef"), None);
    assert_eq!(w.len(), 0);
    assert!(buf.iter().all(|&b| b == 0xaa));

    let mut w = Writer::new(&mut buf);
    assert_eq!(w.put(&0x1234u16), Some(()));
    assert_eq!(w.len(), 2);
    assert_eq!(w.put(&0x1234_5678u64), None);
    assert_eq!(w.len(), 2);
    assert_eq!(&buf[2..], &[0xaa; 4]);

    let mut cur = Cursor::new(&buf);
    assert_eq!(cur.take::<u16>(), Some(0x1234));
    assert_eq!(cur.take::<u64>(), None);
    assert_eq!(cur.bytes(5), None);
    assert_eq!(cur.text(), None);
    assert_eq!(cur.align(8), None);
    assert_eq!(cur.rest(), &[0xaa; 4]);
}

#[test]
fn a_record_goes_out_and_comes_back() {
    let header = Header {
        tag: 0x1234,
        flags: 0xabcd,
        len: 0xdead_beef,
        addr: 0x0102_0304_0506_0708,
    };
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.put(&header).unwrap();
    w.put(&Offset(42)).unwrap();
    w.text(c"carrick").unwrap();
    w.put(&JobId(9)).unwrap();
    w.put(&Offer(3)).unwrap();
    let written = w.len();

    let mut cur = Cursor::new(&buf[..written]);
    assert_eq!(cur.take::<Header>(), Some(header));
    assert_eq!(cur.take::<Offset>(), Some(Offset(42)));
    assert_eq!(cur.text(), Some(c"carrick"));
    assert_eq!(cur.take::<JobId>(), Some(JobId(9)));
    assert_eq!(cur.take::<Offer>(), Some(Offer(3)));
    assert!(cur.is_empty());

    // Larger wire records round-trip too.
    let boot = BootRecord {
        protocol: PROTOCOL,
        bytes: size_of::<BootRecord>() as u32,
        cpus: 2,
        _pad: 0,
        ram_base: 0x1_0000_0000,
        ram_len: 0x4000_0000,
        free_base: 0x1_0001_0000,
        images_base: 0x2_0000_0000,
        images_len: 0x1000_0000,
        counter_hz: 1_000_000,
        slots: 0x1_0002_0000,
        trace: 0x1_0003_0000,
        crash: 0x1_0004_0000,
        platform: [1, 2, 3, 4],
        seed: [7; 32],
    };
    let mut bbuf = [0u8; size_of::<BootRecord>()];
    let mut bw = Writer::new(&mut bbuf);
    bw.put(&boot).unwrap();
    assert_eq!(Cursor::new(&bbuf).take::<BootRecord>(), Some(boot));

    let note = KernelNote {
        protocol: PROTOCOL,
        machine: 62,
        personalities: [PersonalityName::new("linux"); 4],
        registers: [RegisterValue {
            register: 1,
            _pad: 0,
            value: 0x99,
        }; 12],
    };
    assert_eq!(
        Cursor::new(bytes_of(&note)).take::<KernelNote>(),
        Some(note)
    );

    // Misaligned reads and writes through Racy across every offset and length.
    for at in 0..9 {
        let mut raw = Aligned([0; 64]);
        let racy = Racy::of(&mut raw.0[..at + size_of::<Header>()]);
        assert_eq!(racy.write(at, &header), Some(()));
        assert_eq!(racy.read::<Header>(at), Some(header));
        assert_eq!(racy.write(at + 1, &header), None);
        assert_eq!(racy.read::<Header>(at + 1), None);
        assert!(racy.part(at, usize::MAX).is_none());
        assert!(racy.part(usize::MAX, 1).is_none());
    }
    for len in 0..size_of::<Header>() {
        let mut raw = Aligned([0; 64]);
        let racy = Racy::of(&mut raw.0[..len]);
        assert_eq!(racy.read::<Header>(0), None);
        assert_eq!(racy.write(0, &header), None);
    }

    assert_eq!(low_half(0x1_0000_0040), 0x40);
    assert_eq!(low_byte(0x1_0000_0107), 0x07);
    assert_eq!(index(0x1234_5678), 0x1234_5678);
}

#[test]
fn a_header_that_changes_while_we_read_it() {
    const ROUNDS: u32 = if cfg!(miri) { 200 } else { 200_000 };
    struct Shared(UnsafeCell<Aligned>);
    // SAFETY: only accessed through `Racy`.
    unsafe impl Sync for Shared {}
    impl Shared {
        fn racy(&self) -> Racy<'_> {
            // SAFETY: lives for the whole scope, no plain reference exists.
            unsafe { Racy::new(NonNull::new(self.0.get().cast()).unwrap(), 64) }
        }
    }

    let shared = Shared(UnsafeCell::new(Aligned([0; 64])));
    shared.racy().write(0, &Pair { a: 1, b: 1 }).unwrap();
    let done = AtomicBool::new(false);

    thread::scope(|s| {
        s.spawn(|| {
            for i in 0..ROUNDS {
                let v = if i % 2 == 0 { 1 } else { 2 };
                // Single aligned 8-byte atomic store: readers always observe a whole Pair.
                shared.racy().write(0, &Pair { a: v, b: v }).unwrap();
            }
            done.store(true, Relaxed);
        });
        while !done.load(Relaxed) {
            let copy = shared.racy().read::<Pair>(0).unwrap();
            assert_eq!(copy.a, copy.b, "torn Pair observed: {copy:?}");
            assert!(matches!(copy.a, 1 | 2), "unexpected Pair value: {copy:?}");
        }
    });
}
