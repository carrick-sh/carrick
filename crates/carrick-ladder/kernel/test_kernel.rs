//! Nothing here but what every kernel file has to say for itself.
use carrick_arch::CpuId;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_guest_linux::Linux;
use carrick_kernel::{panicked, run, thread_map};
use carrick_ladder::{
    one_each::Cpu,
    toy::{TOY, TOY_WITH_A_CLOCK, Toy},
};
use carrick_linux_abi::LINUX;
use carrick_wire::{BootRecord, ElfNote, PersonalityName, ThreadMap};
use core::{
    panic::PanicInfo,
    ptr::{self, null_mut},
    sync::atomic::{AtomicPtr, Ordering::Relaxed},
};

static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());

#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    run::<Cpu>(record, cpu, |kinds, at| {
        kinds.add(at, Toy::new(|| ()))?;
        let with_a_clock = Toy::with_a_clock(kinds);
        kinds.add(at, with_a_clock)?;
        Linux::add(kinds, at)
    })
}
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // SAFETY: `kernel_main` stored it first of all, and nobody writes to it.
    panicked::<Cpu>(unsafe { &*RECORD.load(Relaxed) }, info)
}
#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([TOY, TOY_WITH_A_CLOCK, LINUX, NOBODY]);
/// For tools on the host. No machine loads it: `kernel.ld`.
#[used]
#[unsafe(link_section = ".carrick.threads")]
static THREADS: ThreadMap = thread_map::<Cpu>();
const NOBODY: PersonalityName = PersonalityName::of(b"");
