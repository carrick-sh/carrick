#![forbid(unsafe_code)]
// A pipe's write end. `Ref` says a destructor "can take any spinlock". With which token?
use carrick_sync::*; use carrick_mem::*; use carrick_ladder::fake_cpu::Fake;
struct WriteEnd { pipe: Ref<Pipe> }
struct Pipe { state: Gate<Clock, ObjectL, Fake> }
impl Drop for WriteEnd { fn drop(&mut self) { let at = &mut At::enter(); self.pipe.state.with(at, |_, _| ()) } }
fn main(){}
