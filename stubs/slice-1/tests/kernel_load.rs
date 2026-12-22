#![no_std]
#![no_main]
#![allow(warnings)]
//! T4a's rows: boot, two CPUs, threads, processes. The program never leaves `load`, so its space stays empty.
use carrick_arch::*; use carrick_kernel::*; use carrick_mem::*; use carrick_sync::*; use carrick_wire::*;
use core::{panic::PanicInfo, ptr::null_mut, sync::atomic::{AtomicPtr, Ordering::*}};
#[cfg(target_arch = "aarch64")] use carrick_cpu_arm64::{Arm64 as Cpu, note};
#[cfg(target_arch = "x86_64")] use carrick_cpu_x86::{X86 as Cpu, note};
type R = Real<Cpu>;
static RECORD: AtomicPtr<BootRecord> = AtomicPtr::new(null_mut());
struct Token(u64); impl State for Token { type Want = u64; type Got = (); const NAME: &'static str = "a token"; fn ready(&self, w: &u64) -> bool { self.0 >= *w } fn take(&mut self, _: &u64) {} }
struct Passer { token: Gate<Token, ObjectL, R>, threads: Pool<Role>, processes: Pool<Role> }
struct Role; impl Pooled for Role { fn last(&mut self, _: &mut At<'_, Drain>) {} }
impl ThreadRole<R> for Role { fn syscall(&self, _: &mut Cx<'_, R>, _: u16) {} fn trouble(&self, _: &mut Cx<'_, R>, _: Trouble) {} fn attention(&self, _: &mut Cx<'_, R>, _: Alerts) {} fn ending(&self, _: &mut Exiting<'_, R>) {} }
impl ProcessRole<R> for Role { fn ending(&self, _: &mut LastOut<'_, R>, _: End) {} fn ask(&self, _: &mut At<'_, Top>, _: Ask) {} fn oom_weight(&self) -> u8 { 1 } fn audit(&self, _: &mut AllIdle<'_, R>) -> Result<(), Finding> { Ok(()) } fn describe(&self, _: &mut StallReport) {} }
impl Personality<R> for Passer {
    fn name(&self) -> PersonalityName { PersonalityName::new("passer") }
    fn admit(&'static self, at: &mut At<'_, Top>, _: &Launch<R>) -> Result<Roles<R>, StartError> {
        Ok(Roles { process: as_dyn!(Ref::new(at, &self.processes, Role)?, dyn ProcessRole<R>), thread: as_dyn!(Ref::new(at, &self.threads, Role)?, dyn ThreadRole<R>) })
    }
    fn load(&self, cx: &mut Cx<'_, R>, what: &Launch<R>) -> Result<(), StartError> {
        for n in 0..1_000_000 { self.token.wait(&mut cx.at, &cx.me, n, Until::default()).map_err(|_| StartError::Killed)?; self.token.with(&mut cx.at, |t, _| t.0 += 1); }
        cx.end_process(End { how: How::Exited, code: 0 }); Ok(())
    }
}
fn two_threads_pass_a_token(at: &mut At<'_, Top>, me: &Current<'_, R>, k: &'static Kernel<R>) -> ! {
    let mut start = || { let payload = Bytes::new(at, &[]).ok()?; k.launch(at, Launch { personality: PersonalityName::new("passer"), payload, stdio: [None, None, None] }).ok() };
    let two = [start(), start()].map(|p| must(p, "no memory for a program"));
    for p in &two { let end = p.closed(at, me, Until::default()); check(matches!(end, Ok(End { how: How::Exited, code: 0 })), "a program didn't end well"); }
    Cpu::halt(HaltCode::DONE)
}
fn kinds(k: &mut Kinds<R>, at: &mut At<'_, Top>) -> Result<(), NoMemory> { k.add(at, Passer { token: Gate::new(Token(0)), threads: Pool::new::<R>(), processes: Pool::new::<R>() }) }
#[unsafe(no_mangle)] fn kernel_main(record: &'static BootRecord, cpu: CpuId) -> ! {
    RECORD.store(core::ptr::from_ref(record).cast_mut(), Release); run_with::<Cpu>(record, cpu, kinds, two_threads_pass_a_token)
}
#[panic_handler] fn panic(info: &PanicInfo<'_>) -> ! {
    match unsafe { RECORD.load(Acquire).as_ref() } { Some(record) => panicked::<Cpu>(record, info), None => Cpu::halt(HaltCode::FATAL) }
}
#[used] #[unsafe(link_section = ".note.carrick")] static NOTE: ElfNote = note([PersonalityName::new("passer"); 4]);
