#![forbid(unsafe_code)]
use carrick_machine::*; use std::cell::Cell;
thread_local!(static SEAT: Cell<Option<&'static Seated>> = const { Cell::new(None) });
struct Loose { file: Option<std::fs::File> } // no `Seated` inside, so it is `Send`
impl Cpu for Loose {
    fn seat(&self) -> &Seated { SEAT.get().expect("not here") }
    fn run(&mut self, _: &Sealed) -> Stop { Stop::Kicked }
    fn registers(&mut self) -> Result<RegisterFile, CpuError> { todo!() }
}
fn main(){ fn send<T: Send + Cpu>() {} send::<Loose>(); }
