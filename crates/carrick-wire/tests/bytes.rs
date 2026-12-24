//! Records, and the two that take bytes apart and put them together.
use carrick_wire::{
    BootRecord, Command, Cursor, ElfNote, JobId, KernelNote, Offer, PersonalityName, Record,
    RegisterValue, Writer, bytes_of, index, low_byte, low_half, record,
};
use std::fmt::Debug;

record! {
    /// Every number, an array, a record, and an array of records.
    struct Mixed {
        a: u8,
        b: [u8; 3],
        c: u32,
        d: u64,
        e: [u16; 2],
        f: JobId,
        g: [Offer; 2],
    }
}
record! {
    /// Its number begins in the middle of a word, wherever the record is.
    #[repr(packed)]
    struct Packed { a: u8, b: u64 }
}

const LONGEST: usize = size_of::<ElfNote>();
/// Aligned like the strictest record, so that an offset is also a misalignment.
#[repr(align(8))]
struct Aligned([u8; LONGEST + 24]);
impl Aligned {
    /// No two neighbours are the same, and nor are two bytes that are 256 apart.
    fn numbered() -> Aligned {
        Aligned(std::array::from_fn(|i| (i + i / 256 + 1) as u8))
    }
}

const UNTOUCHED: [u8; LONGEST + 24] = [0xee; _];

/// Calls a generic function for each record there is.
macro_rules! for_each_record {
    ($f:ident) => {
        for_each_record!($f: u8 u16 u32 u64 i64 [u8; 0] [u8; 7] [u64; 3] [[u16; 2]; 3] Mixed Packed
            BootRecord Command ElfNote JobId KernelNote Offer PersonalityName RegisterValue)
    };
    ($f:ident: $($record:ty)*) => { $( $f::<$record>(); )* };
}

#[test]
fn a_record_goes_out_and_comes_back() {
    fn there_and_back<T: Record + Debug + PartialEq>() {
        let source = Aligned::numbered();
        let want = &source.0[..size_of::<T>()];
        for at in 0..8 {
            let record: T = Cursor::starting(&source.0, at).unwrap().take().unwrap();
            assert_eq!(bytes_of(&record), &source.0[at..][..size_of::<T>()]);
        }
        let record: T = Cursor::new(want).take().unwrap();
        for at in 0..8 {
            let mut there = Aligned([0; _]);
            let mut writer = Writer::new(&mut there.0[at..]);
            writer.put(&record).unwrap();
            assert_eq!(writer.len(), want.len());
            assert_eq!(&there.0[at..][..want.len()], want);
            let back = Cursor::starting(&there.0, at).unwrap().take::<T>();
            assert_eq!(back, Some(record));
        }
    }
    for_each_record!(there_and_back);
}

#[test]
fn fields_are_little_endian_and_in_order() {
    let bytes: Vec<u8> = (1..=36).collect();
    let mixed: Mixed = Cursor::new(&bytes).take().unwrap();
    assert_eq!(size_of::<Mixed>(), 32);
    let want = Mixed {
        a: 1,
        b: [2, 3, 4],
        c: 0x0807_0605,
        d: 0x100f_0e0d_0c0b_0a09,
        e: [0x1211, 0x1413],
        f: JobId(0x1817_1615),
        g: [Offer(0x1c1b_1a19), Offer(0x201f_1e1d)],
    };
    assert_eq!(mixed, want);
    let packed: Packed = Cursor::new(&bytes).take().unwrap();
    assert_eq!((packed.a, { packed.b }), (1, 0x0908_0706_0504_0302));
}

#[test]
fn what_doesnt_fit_doesnt_move_it() {
    fn each_length<T: Record + Debug + PartialEq>() {
        let (size, source) = (size_of::<T>(), Aligned::numbered());
        let record: T = Cursor::new(&source.0).take().unwrap();
        for at in 0..8 {
            for len in 0..size + 9 {
                let all = &source.0[at..at + len];
                let mut cursor = Cursor::new(all);
                let taken = cursor.take::<T>();
                let moved = if len < size { 0 } else { size };
                assert_eq!(taken.is_some(), len >= size, "{size} from {len}");
                assert_eq!(cursor.rest(), &all[moved..], "{size} from {len}");

                let mut there = Aligned(UNTOUCHED);
                let mut writer = Writer::new(&mut there.0[at..at + len]);
                let put = writer.put(&record);
                assert_eq!(put.is_some(), len >= size, "{size} into {len}");
                assert_eq!(writer.len(), moved, "{size} into {len}");
                assert_eq!(writer.is_empty(), moved == 0);
                let (before, rest) = there.0.split_at(at);
                let (record, after) = rest.split_at(moved);
                assert_eq!(record, &source.0[..moved]);
                assert_eq!(before, &UNTOUCHED[..before.len()], "{size} into {len}");
                assert_eq!(after, &UNTOUCHED[..after.len()], "{size} into {len}");
            }
        }
    }
    for_each_record!(each_length);

    // The same for the second of two pieces.
    for (room, first, second) in
        (0..=8).flat_map(|r| (0..=r).flat_map(move |f| (0..=8).map(move |s| (r, f, s))))
    {
        let mut there = [0; 8];
        let mut writer = Writer::new(&mut there[..room]);
        writer.bytes(&[1; 8][..first]).unwrap();
        let fits = first + second <= room;
        assert_eq!(writer.bytes(&[2; 8][..second]).is_some(), fits);
        let moved = if fits { second } else { 0 };
        assert_eq!(writer.len(), first + moved);
        let want = [&[1; 8][..first], &[2; 8][..moved], &[0; 8][first + moved..]].concat();
        assert_eq!(there[..], want, "{first} and {second} into {room}");
    }
}

/// Every place in some bytes, and every way to go on from there, beside the simplest way to say what
/// should happen.
#[test]
fn a_cursor_never_passes_the_end() {
    const BYTES: [u8; 13] = [1, 2, 0, 4, 5, 0, 0, 8, 9, 10, 0, 12, 13];
    for len in 0..=BYTES.len() {
        let all = &BYTES[..len];
        // It either starts there, or gets there.
        let gets_there = |at| {
            let mut cursor = Cursor::new(all);
            cursor.bytes(at).map(|_| cursor)
        };
        let starts = (0..=len).map(|at| (at, Cursor::starting(all, at)));
        for (at, start) in starts.chain((0..=len).map(|at| (at, gets_there(at)))) {
            let start = start.unwrap();
            assert_eq!((start.rest(), start.is_empty()), (&all[at..], at == len));
            // Where it should be afterwards, or `None` if it shouldn't have moved.
            let check = |what: &str, cursor: Cursor<'_>, went: bool, to: Option<usize>| {
                assert_eq!(went, to.is_some(), "{what} at {at} of {len}");
                assert_eq!(
                    cursor.rest(),
                    &all[to.unwrap_or(at)..],
                    "{what} at {at} of {len}"
                );
            };
            let far = [
                usize::MAX,
                usize::MAX - at,
                (usize::MAX - at).wrapping_add(1),
                1 << 63,
            ];
            for n in (0..len + 3).chain(far) {
                let inside = |to: u128| (to <= len as u128).then_some(to as usize);

                let mut cursor = start;
                let piece = cursor.bytes(n);
                let to = inside(at as u128 + n as u128);
                check(&format!("{n} bytes"), cursor, piece.is_some(), to);
                assert_eq!(piece, to.map(|to| &all[at..to]));

                let mut cursor = start;
                let went = cursor.align(n).is_some();
                let next = |n: u128| inside((at as u128).div_ceil(n) * n);
                let to = (n != 0).then(|| next(n as u128)).flatten();
                check(&format!("a multiple of {n}"), cursor, went, to);
            }
            let mut cursor = start;
            let text = cursor.text();
            let zero = (at..len).find(|i| all[*i] == 0);
            check("text", cursor, text.is_some(), zero.map(|i| i + 1));
            assert_eq!(text.map(|t| t.to_bytes()), zero.map(|i| &all[at..i]));
        }
        for past in [len + 1, len + 2, usize::MAX] {
            assert!(Cursor::starting(all, past).is_none(), "{past} of {len}");
        }
    }
}

#[test]
fn texts_go_out_with_their_zero_and_come_back() {
    let texts = [c"hello", c"", c"\xff\x01"];
    let long: usize = texts.iter().map(|t| t.to_bytes_with_nul().len()).sum();
    let mut there = vec![0xee; long];
    let mut writer = Writer::new(&mut there);
    for text in texts {
        writer.text(text).unwrap();
    }
    assert_eq!((writer.len(), writer.text(c"")), (long, None));
    assert_eq!(there, b"hello\0\0\xff\x01\0");
    let mut cursor = Cursor::new(&there);
    for text in texts {
        assert_eq!(cursor.text(), Some(text));
    }
    assert!(cursor.is_empty() && cursor.text().is_none());
}

#[test]
fn only_what_was_asked_for_is_left() {
    for bit in 0..64 {
        let n = 1 << bit;
        assert_eq!(index(n) as u64, n);
        assert_eq!(u64::from(low_half(n)), if bit < 32 { n } else { 0 });
        assert_eq!(u64::from(low_byte(n)), if bit < 8 { n } else { 0 });
    }
    assert_eq!(
        (low_half(u64::MAX), low_byte(u64::MAX)),
        (u32::MAX, u8::MAX)
    );
    assert_eq!(index(u64::MAX), usize::MAX);
}
