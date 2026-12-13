//! A carrier that arms stdio deferral gets its bare fd 1/2 host write back as
//! owned work and runs it after releasing its guards (#4034). These rows pin
//! the dispatcher half: nothing reaches the sink before `run`, the sink's own
//! result survives, a captured route settles in place, and the deferral is
//! one-shot so a plain dispatch after it still writes in place.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io;
use std::sync::{Arc, Mutex};

use super::{
    DispatchError, DispatchOutcome, PipedOutput, PreparedStdio, StdioDispatched, StdioSink,
    StdioSinkWork, SyscallDispatcher, SyscallRequest,
};
use crate::compat::{CompatReporter, SyscallArgs};
use carrick_abi::syscall::nr;

const BASE: u64 = 0x4000_0000;
const BYTES: &[u8] = b"deferred stdio\n";

struct FlatMemory(Vec<u8>);

impl carrick_guest_mem::GuestMemory for FlatMemory {
    fn read_bytes_raw(
        &self,
        address: u64,
        length: usize,
    ) -> Result<Vec<u8>, carrick_guest_mem::MemoryError> {
        let offset = address
            .checked_sub(BASE)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|offset| offset + length <= self.0.len())
            .ok_or(carrick_guest_mem::MemoryError::OutOfBounds { address, length })?;
        Ok(self.0[offset..offset + length].to_vec())
    }

    fn write_bytes_raw(
        &mut self,
        address: u64,
        bytes: &[u8],
    ) -> Result<(), carrick_guest_mem::MemoryError> {
        Err(carrick_guest_mem::MemoryError::OutOfBounds {
            address,
            length: bytes.len(),
        })
    }
}

impl carrick_guest_mem::CurrentMmMemory for FlatMemory {}

/// An embedder writer that records each write, or fails with `errno`.
struct Recording {
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    errno: Option<i32>,
}

impl io::Write for Recording {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(errno) = self.errno {
            return Err(io::Error::from_raw_os_error(errno));
        }
        self.seen.lock().unwrap().push(data.to_vec());
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn piped(errno: Option<i32>) -> (SyscallDispatcher, Arc<Mutex<Vec<Vec<u8>>>>) {
    let dispatcher = SyscallDispatcher::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    dispatcher.set_stdio_sink(StdioSink::Piped {
        stdout: PipedOutput::memory(Box::new(Recording {
            seen: Arc::clone(&seen),
            errno,
        })),
        stderr: PipedOutput::memory(Box::new(io::sink())),
    });
    (dispatcher, seen)
}

fn write_stdout(
    dispatcher: &mut SyscallDispatcher,
    deferring: bool,
) -> Result<StdioDispatched, DispatchError> {
    let context = dispatcher.capture_one_task_context().unwrap();
    let mut memory = FlatMemory(BYTES.to_vec());
    let request = SyscallRequest::new(
        nr::WRITE.raw(),
        SyscallArgs::from([1, BASE, BYTES.len() as u64, 0, 0, 0]),
    );
    let reporter = CompatReporter::default();
    if deferring {
        dispatcher.dispatch_deferring_stdio(&context, request, &mut memory, &reporter)
    } else {
        dispatcher
            .dispatch(&context, request, &mut memory, &reporter)
            .map(StdioDispatched::Outcome)
    }
}

#[test]
fn deferred_write_reaches_the_writer_only_when_run() {
    let (mut dispatcher, seen) = piped(None);
    let StdioDispatched::Sink(work) = write_stdout(&mut dispatcher, true).unwrap() else {
        panic!("a piped stdout write under deferral is handed back");
    };
    assert_eq!(work.len(), BYTES.len());
    assert!(seen.lock().unwrap().is_empty(), "no byte before run");
    assert_eq!(work.run(), BYTES.len() as i64);
    assert_eq!(*seen.lock().unwrap(), vec![BYTES.to_vec()]);
}

#[test]
fn deferred_write_keeps_the_sinks_own_error() {
    let (mut dispatcher, _) = piped(Some(libc::EPIPE));
    let StdioDispatched::Sink(work) = write_stdout(&mut dispatcher, true).unwrap() else {
        panic!("a piped stdout write under deferral is handed back");
    };
    assert_eq!(work.run(), carrick_abi::LINUX_EPIPE.guest_retval());
}

#[test]
fn captured_write_settles_in_place() {
    let mut dispatcher = SyscallDispatcher::new();
    let dispatched = write_stdout(&mut dispatcher, true).unwrap();
    assert!(matches!(
        dispatched,
        StdioDispatched::Outcome(DispatchOutcome::Returned { value }) if value == BYTES.len() as i64
    ));
    assert_eq!(dispatcher.stdout(), BYTES);
}

#[test]
fn deferral_is_one_shot() {
    let (mut dispatcher, seen) = piped(None);
    let StdioDispatched::Sink(work) = write_stdout(&mut dispatcher, true).unwrap() else {
        panic!("a piped stdout write under deferral is handed back");
    };
    drop(work);
    // The next plain dispatch writes in place: the slot was disarmed.
    let StdioDispatched::Outcome(DispatchOutcome::Returned { value }) =
        write_stdout(&mut dispatcher, false).unwrap()
    else {
        panic!("a plain dispatch settles in place");
    };
    assert_eq!(value, BYTES.len() as i64);
    assert_eq!(*seen.lock().unwrap(), vec![BYTES.to_vec()]);
}

#[test]
fn doorbell_bytes_defer_only_for_a_host_sink() {
    let (dispatcher, seen) = piped(None);
    let PreparedStdio::Sink(work) = dispatcher.prepare_stdio_bytes(1, BYTES) else {
        panic!("a piped doorbell write is handed back");
    };
    assert!(seen.lock().unwrap().is_empty(), "no byte before run");
    assert_eq!(work.run(), BYTES.len() as i64);
    let captured = SyscallDispatcher::new();
    assert!(matches!(
        captured.prepare_stdio_bytes(2, BYTES),
        PreparedStdio::Done(DispatchOutcome::Returned { value }) if value == BYTES.len() as i64
    ));
    assert!(matches!(
        captured.prepare_stdio_bytes(3, BYTES),
        PreparedStdio::Done(DispatchOutcome::Errno { .. })
    ));
}

/// A native host-file `Write` record for fd 1 whose reply answered `result`.
fn written_record(result: i64) -> Vec<u8> {
    use carrick_core_abi::host_file::{
        HostFileHeader, HostFileOp, HostFileRequestView, encode, record_len,
    };
    let mut record = vec![0u8; record_len(BYTES.len(), 0).unwrap()];
    let header = HostFileHeader {
        op: HostFileOp::Write,
        table: [1, 2, 3],
        fd: 1,
        flags: 0,
        args: [0; 4],
    };
    encode(&mut record, header, BYTES, 0).unwrap();
    HostFileRequestView::parse(&mut record)
        .unwrap()
        .reply(result, &[])
        .unwrap();
    record
}

fn host_file_work(errno: Option<i32>) -> (StdioSinkWork, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (dispatcher, seen) = piped(errno);
    let PreparedStdio::Sink(work) = dispatcher.prepare_stdio_bytes(1, BYTES) else {
        panic!("a piped stdout write is handed back");
    };
    (work, seen)
}

#[test]
fn host_file_reply_settles_to_the_sinks_own_result() {
    let (work, seen) = host_file_work(None);
    let mut record = written_record(BYTES.len() as i64);
    work.settle_host_file_reply(&mut record).unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![BYTES.to_vec()]);
    let reply = carrick_core_abi::host_file::reply(&record).unwrap();
    assert_eq!(reply.result, BYTES.len() as i64);

    let (work, _) = host_file_work(Some(libc::EPIPE));
    let mut record = written_record(BYTES.len() as i64);
    work.settle_host_file_reply(&mut record).unwrap();
    let reply = carrick_core_abi::host_file::reply(&record).unwrap();
    assert_eq!(reply.result, carrick_abi::LINUX_EPIPE.guest_retval());
}

#[test]
fn host_file_reply_refuses_a_foreign_reply_before_the_sink() {
    let (work, seen) = host_file_work(None);
    // The record answered a different count than the prepared write owes.
    let mut record = written_record(BYTES.len() as i64 - 1);
    let before = record.clone();
    assert!(work.settle_host_file_reply(&mut record).is_err());
    assert!(seen.lock().unwrap().is_empty(), "no byte reached the sink");
    assert_eq!(record, before, "the record is unchanged");
}
