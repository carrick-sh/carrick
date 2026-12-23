//! What is written is what is read, and nothing else is ever read.
use carrick_linux_abi::{Feature, Features, Payload};
use carrick_wire::{Writer, record};
use std::ffi::{CStr, CString};

record! {
    /// As it is on the wire. The crate keeps its own to itself.
    struct Head {
        args: u32,
        env: u32,
        /// A bit for each that is off.
        features: u64,
        program_len: u64,
    }
}
fn raw(args: u32, env: u32, program_len: u64, rest: &[u8]) -> Vec<u8> {
    raw_with(0, args, env, program_len, rest)
}
fn raw_with(features: u64, args: u32, env: u32, program_len: u64, rest: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; size_of::<Head>() + rest.len()];
    let mut to = Writer::new(&mut bytes);
    let head = Head {
        args,
        env,
        features,
        program_len,
    };
    to.put(&head).unwrap();
    to.bytes(rest).unwrap();
    bytes
}
fn written(args: &[&CStr], env: &[&CStr], program: &[u8]) -> Vec<u8> {
    written_with(Features::default(), args, env, program)
}
fn written_with(features: Features, args: &[&CStr], env: &[&CStr], program: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xaa; Payload::len(args, env, program).unwrap()];
    let len = Payload::write(features, args, env, program, &mut bytes);
    assert_eq!(len, Some(bytes.len()), "`len` and `write` don't agree");
    bytes
}
/// `None` if it's refused. If not, everything in it is read, and written again.
fn again(bytes: &[u8]) -> Option<Vec<u8>> {
    let payload = Payload::read(bytes)?;
    let (args, env): (Vec<_>, Vec<_>) = (payload.args().collect(), payload.env().collect());
    let program = payload.program;
    Some(written_with(payload.features, &args, &env, program))
}

#[test]
fn a_payload_comes_out_as_it_went_in() {
    let long = CString::new(vec![b'x'; 200_000]).unwrap();
    let many = vec![c""; 100_000];
    let odd = CString::new([0xff, 0x80, b'\n', 1]).unwrap();
    let programs: [&[u8]; 4] = [b"", b"\0", b"\x7fELF\0\0a\0", &[7; 5000]];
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
            for program in programs {
                let bytes = written(args, env, program);
                let payload = Payload::read(&bytes).expect("what we wrote");
                assert!(payload.args().eq(args.iter().copied()));
                assert!(payload.env().eq(env.iter().copied()));
                assert_eq!(payload.program, program);

                let mut short = vec![0; bytes.len() - 1];
                assert_eq!(
                    Payload::write(Features::default(), args, env, program, &mut short),
                    None
                );
                // The rest of a larger buffer isn't touched.
                let mut large = [&bytes[..], &[0xaa; 9]].concat();
                let len = Payload::write(Features::default(), args, env, program, &mut large);
                assert_eq!(len, Some(bytes.len()));
                assert_eq!(large[bytes.len()..], [0xaa; 9]);
            }
        }
    }
}

/// Every string of up to six bytes, some of them zeros, under every small count. `read` takes exactly what
/// `write` makes, so nothing is missing and nothing is left over, and no two payloads say the same.
#[test]
fn a_payload_with_something_left_over_is_refused() {
    const MOST: usize = 6;
    let all = |len: usize| {
        let bytes =
            move |n: usize| (0..len).map(move |i| [0, b'a', 0xff][n / 3usize.pow(i as u32) % 3]);
        (0..3usize.pow(len as u32)).map(move |n| bytes(n).collect::<Vec<u8>>())
    };
    let (mut taken, mut refused) = (0, 0);
    for rest in (0..=MOST).flat_map(all) {
        for (args, env) in (0..64).map(|n| (n / 8, n % 8)) {
            for program_len in 0..=MOST as u64 + 1 {
                let bytes = raw(args, env, program_len, &rest);
                // The strings are all that comes before the program.
                let strings = rest.len().checked_sub(program_len as usize);
                let strings = strings.map(|len| &rest[..len]);
                let good = strings.is_some_and(|strings| {
                    let zeros = strings.iter().filter(|byte| **byte == 0).count();
                    zeros as u32 == args + env && strings.last().is_none_or(|last| *last == 0)
                });
                let got = again(&bytes);
                let what = || format!("{args} and {env} in {rest:?}, then {program_len}");
                match got {
                    Some(got) => {
                        assert!(good, "read takes what write never makes: {}", what());
                        assert_eq!(got, bytes, "two payloads say the same: {}", what());
                        taken += 1;
                    }
                    None => {
                        assert!(!good, "read refuses what write makes: {}", what());
                        refused += 1;
                    }
                }
            }
        }
    }
    println!("{taken} taken, {refused} refused");
    assert!(taken > 5_000 && refused > 500_000);
}

/// A number can say anything. That costs no more than what is there.
#[test]
fn a_number_that_is_too_large_is_refused() {
    let zeros = vec![0; 1 << 20];
    let len = zeros.len() as u32;
    for (args, env, program_len) in [
        (u32::MAX, 0, 0),
        (0, u32::MAX, 0),
        (u32::MAX, u32::MAX, u64::MAX),
        (1, 1, u64::MAX),
        (0, 0, u64::MAX),
        (0, 0, u64::MAX - size_of::<Head>() as u64 + 1),
        (len, 1, 0),
        (1, len, 0),
        // 32 bits of it would be right.
        (1 << 31, 1 << 31, len.into()),
        (0, 0, (1 << 32) | u64::from(len)),
    ] {
        let bytes = raw(args, env, program_len, &zeros);
        assert!(
            Payload::read(&bytes).is_none(),
            "{args} {env} {program_len}"
        );
    }
    assert!(Payload::read(&raw(len, 0, 0, &zeros)).is_some());
    assert!(Payload::read(&raw(0, 0, len.into(), &zeros)).is_some());
    for len in 0..size_of::<Head>() {
        assert!(Payload::read(&zeros[..len]).is_none(), "no whole head");
    }
}

#[test]
fn a_payload_says_which_features_are_off() {
    let without = |off: &[Feature]| Features::without(off.iter().copied()).expect("a good set");
    let each = Feature::ALL.iter().filter(|one| **one != Feature::Sockets);
    let sets = each.map(|one| without(&[*one]));
    for set in sets.chain([Features::default(), without(Feature::ALL)]) {
        let bytes = written_with(set, &[c"a"], &[c"B=1"], b"program");
        let payload = Payload::read(&bytes).expect("what we wrote");
        assert_eq!(payload.features, set);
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
        let bytes = raw_with(off, 0, 0, 0, b"");
        let got = Payload::read(&bytes);
        assert_eq!(got.is_some(), good, "{off:#x} is off");
        taken += usize::from(good);
    }
    assert_eq!(taken, bits);
}
