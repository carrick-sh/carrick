// 1.1b alone: does it need anything of 1.1c, 1.1d or 1.1e? And 1.2a: a personality that never leaves `load`.
#![allow(warnings)]
use carrick_arch::*; use carrick_kernel::*; use carrick_ladder::fake_cpu::*; use carrick_mem::*; use carrick_sync::*; use carrick_wire::*;
type R = Real<FakeCpu>;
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
fn first(at: &mut At<'_, Top>, me: &Current<'_, R>, k: &'static Kernel<R>) -> ! {
    let payload = Bytes::new(at, &[]).ok().unwrap();
    let one = k.launch(at, Launch { personality: PersonalityName::new("passer"), payload, stdio: [None, None, None] });
    one.ok().unwrap().closed(at, me, Until::default()).is_ok(); FakeCpu::halt(HaltCode::DONE)
}
fn kinds(k: &mut Kinds<R>, at: &mut At<'_, Top>) -> Result<(), NoMemory> { k.add(at, Passer { token: Gate::new(Token(0)), threads: Pool::new::<R>(), processes: Pool::new::<R>() }) }
fn main_of(r: &'static BootRecord, c: CpuId) -> ! { run_with::<FakeCpu>(r, c, kinds, first) }
fn main() { let f: fn(Setup, fn(&'static BootRecord, CpuId) -> !) -> _ = FakeCpu::boot; std::hint::black_box((f as *const (), main_of as *const (), Space::<Fake>::new as *const (), Space::<Fake>::deactivate as *const ())); println!("1.2a's own test builds without user memory"); }
