#![allow(unused, clippy::all)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::{fake_cpu::*, toy::*}; use carrick_mem::*; use carrick_sync::*; use carrick_wire::*;
use core::ops::Range;
type R = Real<FakeCpu>;
fn unmap(layout: &RwMutex<u32, LayoutL, Fake>, pages: Shootdown<'_, Fake>, at: &mut At<Top>, me: &Current<Fake>) { layout.write(at, me, |_, at| pages.release(at)); }
fn at_drain(pages: Shootdown<'_, Fake>, at: &mut At<Drain>) { pages.release(at) }
fn dropped(pages: Shootdown<'_, Fake>) { drop(pages) }
fn use_all<S: Sys>(m: &'static Memory<S>, pool: &'static Pool<carrick_ladder::Thing>, at: &mut At<Top>, me: &Current<S>) {
    let f = m.frames.take(at); let g = f.clone(); drop((f.ok(), g.ok()));
    let r = Ref::new(at, pool, carrick_ladder::Thing); drop(r.ok());
    let z: Result<&'static [core::sync::atomic::AtomicU8], _> = m.keep_zeroed(at, 1 << 16);
    m.check(&mut at.lend()); let s = m.stacks.take(at);
    drain_here::<S>(&mut at.lend());
}
fn never(at: &mut At<'_, Top>, me: &Current<'_, R>, k: &'static Kernel<R>) -> ! { loop {} }
fn kinds(k: &mut Kinds<R>, at: &mut At<'_, Top>) -> Result<(), NoMemory> { k.add(at, Toy::new()) }
fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! { run::<FakeCpu>(record, cpu, kinds) }
fn test_main(record: &'static BootRecord, cpu: CpuId) -> ! { run_with::<FakeCpu>(record, cpu, kinds, never) }
fn main() {
    let keep: &[*const ()] = &[unmap as _, at_drain as _, dropped as _, use_all::<Fake> as _, use_all::<R> as _, kernel_main as _, test_main as _,
        Memory::<Fake>::new as unsafe fn(Range<Gpa>) -> _ as _, panicked::<FakeCpu> as _, ThisCpu::<Fake>::install as _,
        Requests::<Fake>::new as _, HostPort::<Fake>::start as _, Process::<Fake>::loaded as _];
    std::hint::black_box(keep);
    let setup = Setup { cpus: 2, ram: 4 << 20, drain: drain_here::<Fake> };
    std::hint::black_box((&setup, FakeCpu::boot as fn(_, _) -> _));
    println!("sizes: Memory {} Kernel {} ThisCpu {} Requests {} Shootdown {} Owners {}", size_of::<Memory<R>>(), size_of::<Kernel<R>>(), size_of::<ThisCpu<R>>(), size_of::<Requests<R>>(), size_of::<Shootdown<'static, R>>(), size_of::<Owners>());
}
