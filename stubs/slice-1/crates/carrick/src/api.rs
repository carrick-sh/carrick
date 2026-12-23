use crate::{End, PersonalityName, StartError, Stdio, Wreck};
use carrick_wire::Count;
use std::{fmt, io, io::PipeReader, sync::Arc, time::Duration};

/// A kernel file.
#[derive(Clone)]
pub struct System {
    kernel: Arc<[u8]>,
}
impl System {
    pub fn from_kernel_file(bytes: Vec<u8>) -> System {
        System { kernel: bytes.into() }
    }
}
/// The last one to go stops the machine. [`Machine::shutdown`] is the orderly way.
#[derive(Clone)]
pub struct Machine {
    inner: Arc<Inner>,
}
struct Inner {
    vm: Arc<dyn crate::backend::Vm>,
}
impl Machine {
    pub fn new(system: System) -> Result<Machine, Error> {
        Machine::builder(system).start()
    }
    pub fn builder(system: System) -> Builder {
        todo!()
    }
    pub fn run(&self, what: impl Into<LaunchSpec>) -> Result<Running, Error> {
        todo!()
    }
    /// How often this host refused to run the guest, and was asked again. Not 0: the host is having trouble,
    /// and the programs only lost time.
    pub fn entry_refusals(&self) -> u64 {
        todo!()
    }
    /// Programs may go on for `grace`, and then they are killed. Returns once every thread has been
    /// joined.
    pub fn shutdown(self, grace: Duration) -> Result<(), ShutdownError> {
        self.shutdown_counted(grace).map(drop)
    }
    #[doc(hidden)]
    pub fn shutdown_counted(self, grace: Duration) -> Result<Counts, ShutdownError> {
        todo!()
    }
}
/// Two CPUs and 1 GiB, unless it's told otherwise.
pub struct Builder {
    system: System,
}
impl Builder {
    pub fn cpus(self, n: u32) -> Builder {
        todo!()
    }
    pub fn memory(self, bytes: u64) -> Builder {
        todo!()
    }
    /// KVM needs a signal that nobody else in this process uses. Elsewhere this changes nothing.
    pub fn kick_signal(self, signal: i32) -> Builder {
        todo!()
    }
    pub fn seed(self, seed: [u8; 32]) -> Builder {
        todo!()
    }
    pub fn start(self) -> Result<Machine, Error> {
        todo!()
    }
}
pub struct LaunchSpec {
    pub personality: PersonalityName,
    pub payload: Vec<u8>,
    pub stdout: Stdio,
    pub stderr: Stdio,
}
pub struct Running {
    machine: Machine,
}
impl Running {
    pub fn loaded(&self) -> Result<(), Error> {
        todo!()
    }
    pub fn wait(&self) -> Result<End, Error> {
        todo!()
    }
    pub fn wait_with_output(self) -> Result<Output, Error> {
        todo!()
    }
    pub fn kill(&self) -> Result<(), Error> {
        todo!()
    }
    pub fn take_stdout(&mut self) -> Option<PipeReader> {
        todo!()
    }
    pub fn take_stderr(&mut self) -> Option<PipeReader> {
        todo!()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    pub end: End,
    /// Empty unless it was captured.
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
/// Exact, for tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counts {
    /// In [`Count`]'s order.
    pub kernel: [u64; Count::ALL],
    pub doorbells: u64,
    /// How often a CPU's thread came out for anything but a doorbell. One for each CPU, at the end.
    pub stops: u64,
}
#[derive(Debug)]
pub enum Error {
    /// No KVM and no Hypervisor.framework.
    NoHypervisor,
    /// It's there, but this process may not use it.
    NoPermission,
    /// This OS allows one machine for each process, and there is one.
    OneMachinePerProcess,
    /// The host has no more machines to give.
    TooManyMachines,
    /// Choose another with [`Builder::kick_signal`].
    SignalInUse(i32),
    /// The guest can't see so much. This is the most.
    TooMuchMemory { most: u64 },
    /// The host lacks something that carrick needs.
    HostLacks(&'static str),
    BadKernel(carrick_machine::BadKernel),
    /// The payload is larger than the kernel's buffer. This is the most.
    TooBig { most: usize },
    NotStarted(StartError),
    /// The kernel died, or asked for something that makes no sense.
    Kernel(Arc<Wreck>),
    /// The machine has been shut down.
    Stopped,
    Host(io::Error),
}
#[derive(Debug)]
pub enum ShutdownError {
    /// The machine has stopped, but these lent streams still block a thread each. Guest memory stays
    /// until they let go.
    Stuck(Vec<Lent>),
    Failed(Error),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lent {
    Stdout,
    Stderr,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        todo!()
    }
}
impl std::error::Error for Error {}
impl From<carrick_machine::CreateError> for Error {
    fn from(why: carrick_machine::CreateError) -> Error {
        use carrick_machine::CreateError::*;
        match why {
            Absent => Error::NoHypervisor,
            Denied => Error::NoPermission,
            Busy => Error::TooManyMachines,
            OnePerProcess => Error::OneMachinePerProcess,
            SignalInUse(signal) => Error::SignalInUse(signal),
            TooMuch { most } => Error::TooMuchMemory { most },
            Lacks(what) => Error::HostLacks(what),
            Host(why) => Error::Host(why),
        }
    }
}
