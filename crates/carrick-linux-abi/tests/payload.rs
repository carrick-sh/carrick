//! What is written is what is read, and nothing else is ever read.
use carrick_linux_abi::{Feature, Features, First, Payload, Told};
use carrick_wire::{Writer, record};
use std::ffi::{CStr, CString};

record! {
    /// As it is on the wire. The crate keeps its own to itself.
    struct Head {
        args: u32,
        env: u32,
        /// A bit for each that is off.
        features: u64,
    }
}
/// The head, the program's path and its folder, and then whatever is in `rest`.
fn raw(features: u64, args: u32, env: u32, rest: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; size_of::<Head>() + HERE.len() + rest.len()];
    let mut to = Writer::new(&mut bytes);
    let head = Head {
        args,
        env,
        features,
    };
    to.put(&head).unwrap();
    to.bytes(HERE).unwrap();
    to.bytes(rest).unwrap();
    bytes
}
/// The shortest path and folder.
const HERE: &[u8] = b"\0/\0";
fn here(features: Features) -> First<'static> {
    First {
        path: c"",
        folder: c"/",
        features,
    }
}
fn written(args: &[&CStr], env: &[&CStr]) -> Vec<u8> {
    written_with(&here(Features::default()), args, env)
}
fn written_with(first: &First<'_>, args: &[&CStr], env: &[&CStr]) -> Vec<u8> {
    let mut bytes = vec![0xaa; Payload::len(first, args, env).unwrap()];
    let len = Payload::write(first, args, env, &mut bytes);
    assert_eq!(len, Some(bytes.len()), "`len` and `write` don't agree");
    bytes
}
/// `None` if it's refused. If not, everything in it is read, and written again.
fn again(bytes: &[u8]) -> Option<Vec<u8>> {
    let payload = Payload::read(bytes)?;
    let (args, env): (Vec<_>, Vec<_>) = (payload.args().collect(), payload.env().collect());
    Some(written_with(&payload.first(), &args, &env))
}

#[test]
fn a_payload_comes_out_as_it_went_in() {
    let long = CString::new(vec![b'x'; 200_000]).unwrap();
    let many = vec![c""; 100_000];
    let odd = CString::new([0xff, 0x80, b'\n', 1]).unwrap();
    let texts: [&[&CStr]; 6] = [
        &[],
        &[c""],
        &[c"hello", c"", c"--flag=1"],
        &[&odd, c"A=1"],
        &[&long],
        &many,
    ];
    for args in texts {
        for env in texts {
            let bytes = written(args, env);
            let payload = Payload::read(&bytes).expect("what we wrote");
            assert!(payload.args().eq(args.iter().copied()));
            assert!(payload.env().eq(env.iter().copied()));
            let strings: Vec<u8> = args
                .iter()
                .chain(env)
                .flat_map(|text| text.to_bytes_with_nul())
                .copied()
                .collect();
            assert_eq!(payload.strings(), strings);
            let told = Told {
                args: args.len(),
                env: env.len(),
                bytes: strings.len(),
            };
            assert_eq!(payload.told(), told);

            let mut short = vec![0; bytes.len() - 1];
            let first = here(Features::default());
            let write = |into: &mut [u8]| Payload::write(&first, args, env, into);
            assert_eq!(write(&mut short), None);
            // The rest of a larger buffer isn't touched.
            let mut large = [&bytes[..], &[0xaa; 9]].concat();
            assert_eq!(write(&mut large), Some(bytes.len()));
            assert_eq!(large[bytes.len()..], [0xaa; 9]);
        }
    }
}

/// The kernel goes there itself, so neither may be mistaken for the other, or for an argument.
#[test]
fn a_payload_says_where_the_program_is() {
    let odd = CString::new([0xff, 0x80, b'\n', 1]).unwrap();
    for (path, folder) in [
        (c"/bin/hello", c"/"),
        (c"hello", c"/home/somebody"),
        (c"", c""),
        (odd.as_c_str(), c"/a b"),
    ] {
        let features = Features::default();
        let first = First {
            path,
            folder,
            features,
        };
        let bytes = written_with(&first, &[c"a"], &[c"B=1"]);
        let payload = Payload::read(&bytes).expect("what we wrote");
        assert_eq!(payload.first(), first, "where it is, and where it begins");
        assert!(payload.args().eq([c"a"]) && payload.env().eq([c"B=1"]));
        let text = first.path.to_bytes_with_nul().len() + first.folder.to_bytes_with_nul().len();
        for len in 0..size_of::<Head>() + text {
            assert!(Payload::read(&bytes[..len]).is_none(), "it ends in there");
        }
    }
}

/// Every string of so many bytes: zeros, letters, and what is no letter.
fn all(len: usize) -> impl Iterator<Item = Vec<u8>> {
    let bytes =
        move |n: usize| (0..len).map(move |i| [0, b'a', 0xff][n / 3usize.pow(i as u32) % 3]);
    (0..3usize.pow(len as u32)).map(move |n| bytes(n).collect())
}
/// What is `good`, `read` takes, and `write` makes exactly that of it again. So nothing is missing and nothing is left over,
/// and no two payloads say the same. All else is refused.
fn takes(good: bool, bytes: &[u8], what: impl Fn() -> String) {
    match again(bytes) {
        Some(got) => {
            assert!(good, "read takes what write never makes: {}", what());
            assert_eq!(got, bytes, "two payloads say the same: {}", what());
        }
        None => assert!(!good, "read refuses what write makes: {}", what()),
    }
}
/// Every string of up to six bytes under every small count.
#[test]
fn a_payload_with_something_left_over_is_refused() {
    let (mut taken, mut refused) = (0, 0);
    for strings in (0..=6).flat_map(all) {
        for (args, env) in (0..64).map(|n| (n / 8, n % 8)) {
            let zeros = strings.iter().filter(|byte| **byte == 0).count();
            let good = zeros as u32 == args + env && strings.last().is_none_or(|last| *last == 0);
            let bytes = raw(0, args, env, &strings);
            takes(good, &bytes, || format!("{args} and {env} in {strings:?}"));
            *(if good { &mut taken } else { &mut refused }) += 1;
        }
    }
    println!("{taken} taken, {refused} refused");
    assert!(taken > 1_000 && refused > 50_000);
}
/// A number can say anything. That costs no more than what is there.
#[test]
fn a_number_that_is_too_large_is_refused() {
    let zeros = vec![0; 1 << 20];
    let len = zeros.len() as u32;
    for (args, env) in [
        (u32::MAX, 0),
        (0, u32::MAX),
        (u32::MAX, u32::MAX),
        (len, 1),
        (1, len),
        // 32 bits of it would be right.
        (1 << 31, 1 << 31),
    ] {
        let read = raw(0, args, env, &zeros);
        assert!(Payload::read(&read).is_none(), "{args} {env}");
    }
    assert!(Payload::read(&raw(0, len, 0, &zeros)).is_some());
    for len in 0..size_of::<Head>() {
        assert!(Payload::read(&zeros[..len]).is_none(), "no whole head");
    }
}

#[test]
fn a_payload_says_which_features_are_off() {
    let without = |off: &[Feature]| Features::without(off.iter().copied()).expect("a good set");
    let each = Feature::ALL.iter().filter(|one| **one != Feature::Sockets);
    let sets = each.map(|one| without(&[*one]));
    let others = [
        Features::default(),
        Features::EVERYTHING,
        without(Feature::ALL),
    ];
    for set in sets.chain(others) {
        let first = here(set);
        let bytes = written_with(&first, &[c"a"], &[c"B=1"]);
        let payload = Payload::read(&bytes).expect("what we wrote");
        assert_eq!(payload.first().features, set);
        assert!(payload.args().eq([c"a"]) && payload.env().eq([c"B=1"]));
    }
}
/// A bit for something that isn't in the list, or for a set that nobody can make.
#[test]
fn a_payload_with_senseless_features_is_refused() {
    let bits = Feature::ALL.len();
    let mut taken = 0;
    for off in (0..64).map(|n| 1 << n).chain([1 << bits | 2, u64::MAX, 0]) {
        let good = match off {
            0 => true,
            // Sockets alone, and the internet needs them.
            1 => false,
            _ => off >> bits == 0,
        };
        let bytes = raw(off, 0, 0, &[]);
        let got = Payload::read(&bytes);
        assert_eq!(got.is_some(), good, "{off:#x} is off");
        taken += usize::from(good);
    }
    assert_eq!(taken, bits);
}
