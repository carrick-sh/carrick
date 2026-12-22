#![allow(warnings)]
use carrick_arch::*; use carrick_linux_abi::*; use carrick_mem::*; use carrick_sync::*; use carrick_wire::StartError; use carrick_ladder::fake_cpu::Fake;
struct Start { pc: UserVa, sp: UserVa }
fn place<S: Sys>(space: &Space<S>, at: &mut At<'_, Top>, me: &Current<'_, S>, what: &Payload<'_>, ours: carrick_elf::Machine) -> Result<Start, StartError> {
    let program = Program::parse(what.program, ours).map_err(|_| StartError::BadProgram)?;
    for part in program.parts() {
        let part = part.ok_or(StartError::BadProgram)?;
        let skip = part.at.get() % PAGE as u64;
        let pages = Pages(((skip + part.len) as usize).div_ceil(PAGE));
        let start = space.map(at, me, NewMapping { at: UserVa::new(part.at.get() - skip), pages, rights: Rights { write: true, execute: false }, what: Mapped::Private(None) }).map_err(|_| StartError::NoMemory)?;
        let to = UserRange::new(part.at.get(), part.bytes.len()).ok_or(StartError::BadProgram)?;
        let mut copy = [0u8; 256];
        Transfer::new(space, to).put(at, me, &carrick_wire::Racy::of(&mut copy)).map_err(|_| StartError::Killed)?;
        space.protect(at, me, VaRange { start, pages }, Some(part.rights)).map_err(|_| StartError::NoMemory)?;
    }
    Ok(Start { pc: program.entry, sp: program.entry })
}
fn main() { let f: fn(&Space<Fake>, &mut At<'_, Top>, &Current<'_, Fake>, &Payload<'_>, carrick_elf::Machine) -> _ = place::<Fake>; std::hint::black_box(f as *const ()); println!("place builds on Fake"); }
