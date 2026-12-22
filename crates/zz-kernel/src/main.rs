#![no_std]
#![no_main]
use carrick_arch::{Arch, CpuId}; use carrick_kernel::*; use carrick_mem::NoMemory; use carrick_sync::{At, Top}; use carrick_wire::*;
use core::{panic::PanicInfo, ptr::null_mut, sync::atomic::{AtomicPtr, Ordering::*}};
#[cfg(target_arch = "aarch64")] use carrick_cpu_arm64::{Arm64 as Cpu, note};
#[cfg(target_arch = "x86_64")] use carrick_cpu_x86::{X86 as Cpu, note};
static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(core::ptr::from_ref(record).cast_mut(), Release);
    run::<Cpu>(record, cpu, kinds)
}
fn kinds(_: &mut Kinds<Real<Cpu>>, _: &mut At<'_, Top>) -> Result<(), NoMemory> { Ok(()) }
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // SAFETY: null, or the record that lives as long as the machine.
    match unsafe { RECORD.load(Acquire).as_ref() } { Some(record) => panicked::<Cpu>(record, info), None => Cpu::halt(HaltCode::FATAL) }
}
#[used] #[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([PersonalityName::new("none"); 4]);
