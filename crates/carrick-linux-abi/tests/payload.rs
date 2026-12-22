use carrick_linux_abi::{Payload, PayloadError, Strings};

#[test]
fn a_payload_comes_out_as_it_went_in() {
    let args = [b"hello".as_slice(), b"", b"--flag=1"];
    let env = [b"A=1".as_slice(), b"EMPTY="];
    let program = b"\x7fELF\x00\xff\x01binary";

    let input = Payload {
        args: Strings::from_list(&args).expect("valid args"),
        env: Strings::from_list(&env).expect("valid env"),
        program,
    };
    let needed = input.encoded_len().expect("encoded len");
    let mut buf = vec![0u8; needed];
    let written = input.write(&mut buf).expect("write");
    assert_eq!(written, needed);

    let output = Payload::read(&buf[..written]).expect("read");
    assert_eq!(output, input);
    assert_eq!(output.args.iter().collect::<Vec<_>>(), args);
    assert_eq!(output.env.iter().collect::<Vec<_>>(), env);
    assert_eq!(output.program, program);

    // Re-encoding the decoded payload produces identical bytes.
    let mut buf2 = vec![0u8; needed];
    assert_eq!(output.write(&mut buf2).expect("rewrite"), needed);
    assert_eq!(buf2, buf);

    // Empty payload round-trips.
    let empty = Payload {
        args: Strings::EMPTY,
        env: Strings::EMPTY,
        program: b"",
    };
    let mut ebuf = [0u8; 20];
    assert_eq!(empty.write(&mut ebuf).expect("write empty"), 20);
    assert_eq!(Payload::read(&ebuf).expect("read empty"), empty);

    // Buffer too small.
    let mut short = vec![0u8; needed - 1];
    assert_eq!(
        input.write(&mut short).unwrap_err(),
        PayloadError::BufferTooSmall {
            needed,
            available: needed - 1
        }
    );

    // Every truncation fails.
    for len in 0..needed {
        assert_eq!(
            Payload::read(&buf[..len]).unwrap_err(),
            PayloadError::Truncated
        );
    }

    // Trailing byte fails.
    let mut extra = buf.clone();
    extra.push(0);
    assert_eq!(
        Payload::read(&extra).unwrap_err(),
        PayloadError::TrailingBytes { extra: 1 }
    );

    // Embedded NUL refused.
    assert_eq!(
        Strings::from_list(&[b"bad\0arg"]).unwrap_err(),
        PayloadError::EmbeddedNul
    );

    // Count == 0 with non-empty string bytes.
    let mut bad = vec![0u8; 21];
    bad[4..8].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        Payload::read(&bad).unwrap_err(),
        PayloadError::MalformedStrings
    );

    // Count == 1 with empty string bytes.
    let mut bad = vec![0u8; 20];
    bad[0..4].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        Payload::read(&bad).unwrap_err(),
        PayloadError::MalformedStrings
    );

    // Missing trailing NUL.
    let mut bad = vec![0u8; 23];
    bad[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad[4..8].copy_from_slice(&3u32.to_le_bytes());
    bad[20..23].copy_from_slice(b"abc");
    assert_eq!(
        Payload::read(&bad).unwrap_err(),
        PayloadError::MalformedStrings
    );

    // NUL count mismatch (2 NULs, count says 1).
    let mut bad = vec![0u8; 24];
    bad[0..4].copy_from_slice(&1u32.to_le_bytes());
    bad[4..8].copy_from_slice(&4u32.to_le_bytes());
    bad[20..24].copy_from_slice(b"a\0b\0");
    assert_eq!(
        Payload::read(&bad).unwrap_err(),
        PayloadError::MalformedStrings
    );

    // Length overflow in header.
    let mut bad = vec![0u8; 20];
    bad[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    bad[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Payload::read(&bad).unwrap_err(),
        PayloadError::Truncated | PayloadError::LengthOverflow
    ));
}
