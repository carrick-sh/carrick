//! How `kernel/memory.rs` starts and ends.
use crate::{
    code_tests, cx::Cx, file_tests, load_tests, mapped_file_tests, memory_tests, move_tests,
    new_pages_tests, object_tests, shared_tests, space_tests,
};
use carrick_arch::{Arch, CpuId, Frame, Gpa, HaltCode, PAGE};
use carrick_bare::Shared;
#[cfg(target_arch = "aarch64")]
use carrick_cpu_arm64::note;
#[cfg(target_arch = "x86_64")]
use carrick_cpu_x86::note;
use carrick_kernel::panicked;
use carrick_ladder::{
    kernels::MEMORY,
    one_each::{Cpu, OneEach, OwnSeat, own_errands},
};
use carrick_sync::{Current, Word};
use carrick_wire::{BootRecord, ElfNote, PersonalityName};
use core::{
    panic::PanicInfo,
    ptr::{self, null_mut},
    sync::atomic::{
        AtomicPtr,
        Ordering::{Relaxed, SeqCst},
    },
};

static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
pub fn record() -> &'static BootRecord {
    // SAFETY: `kernel_main` stored it first of all, and nobody writes to it.
    unsafe { &*RECORD.load(Relaxed) }
}

#[unsafe(no_mangle)]
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(ptr::from_ref(record).cast_mut(), Relaxed);
    let page = Frame(Shared::at(record).0 / PAGE as u64);
    // Without the last ones, so that the end isn't a round number: RAM may have any size.
    let end = record.ram_base + record.ram_len - 212 * PAGE as u64;
    let free = Gpa(record.free_base)..Gpa(end);
    // SAFETY: the runner put it there before any CPU ran, and all its uses are atomic.
    let shared: &'static Shared = unsafe { Cpu::window(page).cast().as_ref() };
    // SAFETY: the first thing that every CPU does. Nobody has used what is free.
    let at = unsafe { OneEach::enter(cpu, free.clone(), record.images(), own_errands) };
    let word = Word::new(OwnSeat::default());
    let word = &raw const word;
    // SAFETY: it's this thread's, and stays where it is, because this function never returns.
    let me = unsafe { Current::new(&*word) };
    let mut cx = Cx::new(at, me, cpu, record.cpus, shared, free);
    // Every CPU that the runner promised is here, so a missing one can't pass.
    cx.meet();
    let test = MEMORY[shared.test.load(Relaxed) as usize].name;
    let rows = [
        memory_tests::row,
        space_tests::row,
        shared_tests::row,
        move_tests::row,
        object_tests::row,
        file_tests::row,
        mapped_file_tests::row,
        new_pages_tests::row,
        code_tests::row,
        load_tests::row,
    ];
    let known = rows.iter().any(|row| row(&mut cx, test));
    assert!(known, "{test} isn't in this kernel file");
    memory_tests::check(&mut cx);
    if cpu == CpuId(0) {
        Cpu::halt(HaltCode::DONE)
    }
    loop {
        Cpu::cpu().pending.swap(0, SeqCst);
        Cpu::idle()
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    panicked::<Cpu>(record(), info)
}

#[used]
#[unsafe(link_section = ".note.carrick")]
static NOTE: ElfNote = note([PersonalityName::of(b"bare"); 4]);
