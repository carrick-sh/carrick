#![no_std]
#![no_main]
//! `carrick-mem` on a real CPU, before there is a kernel.
use carrick_arch::*; use carrick_ladder::one_each::{Cpu, OneEach, own_errands}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::*;
use core::panic::PanicInfo;
#[cfg(target_arch = "aarch64")] use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")] use carrick_cpu_x86::note;
/// A page loses the right to be written: afterwards no CPU can write there, and the bytes can run.
fn a_right_goes_everywhere(at: &mut At<'_, Top>, me: &Current<'_, OneEach>) {
    let before = OneEach::counts();
    let space = must(Space::<OneEach>::new(at).ok(), "no memory");
    let page = NewMapping { at: None, pages: Pages(1), rights: Rights { write: true, execute: false }, what: Mapped::Private(None) };
    let va = must(space.map(at, me, page).ok(), "no room");
    // SAFETY: `space` stays until `deactivate`.
    unsafe { space.activate() };
    let mut bytes = *b"hello"; let to = must(UserRange::new(va.get(), 5), "outside");
    check(Transfer::new(&space, to).put(at, me, &Racy::of(&mut bytes)).is_ok(), "a page that's there took no bytes");
    check(space.protect(at, me, VaRange { start: va, pages: Pages(1) }, Some(Rights { write: false, execute: true })).is_ok(), "refused");
    check(Transfer::new(&space, to).put(at, me, &Racy::of(&mut bytes)).is_err(), "a page without the right took bytes");
    Space::<OneEach>::deactivate(); drop(space); own_errands(&mut at.lend());
    let out = |c: &[u64; Count::ALL]| c[Count::FrameOut as usize] - c[Count::FrameBack as usize];
    check(out(&before) == out(&OneEach::counts()), "frames were left behind");
}
#[unsafe(no_mangle)] fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    // SAFETY: the first thing that every CPU does.
    let mut at = unsafe { OneEach::enter(cpu, Gpa(record.free_base)..Gpa(record.ram_base + record.ram_len), own_errands) };
    let word = Word::new(Default::default()); let me = unsafe { Current::new(&word) };
    a_right_goes_everywhere(&mut at, &me); Cpu::halt(HaltCode::DONE)
}
#[panic_handler] fn panic(_: &PanicInfo<'_>) -> ! { Cpu::halt(HaltCode::FATAL) }
#[used] #[unsafe(link_section = ".note.carrick")] static NOTE: ElfNote = note([PersonalityName::new("bare"); 4]);
