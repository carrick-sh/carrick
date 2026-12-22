use carrick_linux_abi::{BadEnd, ExitCode, Signal, Status};
use carrick_wire::{End, How};

#[test]
fn an_end_becomes_the_right_status() {
    assert_eq!(
        Status::try_from(End {
            how: How::Exited,
            code: 0
        }),
        Ok(Status::Exited(ExitCode::new(0).unwrap()))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Exited,
            code: 7
        }),
        Ok(Status::Exited(ExitCode::new(7).unwrap()))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Exited,
            code: 255
        }),
        Ok(Status::Exited(ExitCode::new(255).unwrap()))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Exited,
            code: 256
        }),
        Err(BadEnd::ExitCodeOutOfRange(256))
    );

    assert_eq!(
        Status::try_from(End {
            how: How::Faulted,
            code: 0
        }),
        Ok(Status::Signalled(Signal::SIGSEGV))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Faulted,
            code: 7
        }),
        Ok(Status::Signalled(Signal::new(7).unwrap()))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Faulted,
            code: 65
        }),
        Err(BadEnd::SignalOutOfRange(65))
    );

    assert_eq!(
        Status::try_from(End {
            how: How::Killed,
            code: 0
        }),
        Ok(Status::Signalled(Signal::SIGKILL))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Killed,
            code: 15
        }),
        Ok(Status::Signalled(Signal::new(15).unwrap()))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::Killed,
            code: 65
        }),
        Err(BadEnd::UnexpectedCode {
            how: How::Killed,
            code: 65
        })
    );

    assert_eq!(
        Status::try_from(End {
            how: How::OutOfMemory,
            code: 0
        }),
        Ok(Status::Signalled(Signal::SIGKILL))
    );
    assert_eq!(
        Status::try_from(End {
            how: How::OutOfMemory,
            code: 9
        }),
        Err(BadEnd::UnexpectedCode {
            how: How::OutOfMemory,
            code: 9
        })
    );

    assert_eq!(ExitCode::from_arg(263).get(), 7);
    assert_eq!(ExitCode::from_arg(7 | (1u64 << 32)).get(), 7);
    assert_eq!(ExitCode::from_arg(u64::MAX).get(), 255);
    assert_eq!(ExitCode::new(256), None);

    assert_eq!(Signal::new(0), None);
    assert_eq!(Signal::new(1).map(Signal::get), Some(1));
    assert_eq!(Signal::new(64).map(Signal::get), Some(64));
    assert_eq!(Signal::new(65), None);
}
