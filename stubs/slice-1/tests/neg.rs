use carrick_ladder::fake_cpu::Fake; use carrick_mem::Shootdown; use carrick_sync::*;
fn f(gate: &Gate<Clock, HeapL, Fake>, pages: Shootdown<'_, Fake>, at: &mut At<Top>) { gate.with(at, |_, at| pages.release(at)) }
fn main() { let g: fn(&_, _, &mut At<Top>) = f; std::hint::black_box(g); }
