#![no_std]
#![no_main]
//! `kernel-test`: the toy in a real kernel file. `first` starts two programs that pass a token, and halts when both are over.
use carrick_arch::{Arch, CpuId}; use carrick_kernel::*; use carrick_ladder::toy::{TOY, Toy}; use carrick_mem::*; use carrick_sync::{At, Current, Top, Until}; use carrick_wire::*;
use core::{panic::PanicInfo, ptr::null_mut, sync::atomic::{AtomicPtr, Ordering::*}};
#[cfg(target_arch = "aarch64")] use carrick_cpu_arm64::{Arm64 as Cpu, note};
#[cfg(target_arch = "x86_64")] use carrick_cpu_x86::{X86 as Cpu, note};
type R = Real<Cpu>;
static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
static PROGRAM: [u8; 64] = [0; 64]; // `toy_token`, from 1.6a
#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(core::ptr::from_ref(record).cast_mut(), Release);
    run_with::<Cpu>(record, cpu, |kinds, at| kinds.add(at, Toy::new()), two_pass_a_token)
}
fn two_pass_a_token(at: &mut At<'_, Top>, me: &Current<'_, R>, kernel: &'static Kernel<R>) -> ! {
    let mut start = || { let payload = Bytes::new(at, &PROGRAM).ok()?; kernel.launch(at, Launch { personality: TOY, payload, stdio: [None, None, None] }).ok() };
    let two = [start(), start()].map(|p| must(p, "no memory for a program"));
    for p in &two { let end = p.closed(at, me, Until::default()); check(matches!(end, Ok(End { how: How::Exited, code: 0 })), "a program didn't end well"); }
    Cpu::halt(HaltCode::DONE)
}
#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    // SAFETY: null, or the record that lives as long as the machine.
    match unsafe { RECORD.load(Acquire).as_ref() } { Some(record) => panicked::<Cpu>(record, info), None => Cpu::halt(HaltCode::FATAL) }
}
#[used] #[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([TOY; 4]);
