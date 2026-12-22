// A read that a signal may interrupt: `Until { accept }` has nowhere to go.
use carrick_kernel::*; use carrick_mem::*; use carrick_sync::*; use carrick_ladder::fake_cpu::Fake;
fn sys_read(s: &Stream<Fake>, cx: &mut Cx<Fake>, to: &mut Transfer<Fake>, until: Until) -> Result<usize, StreamEnd> { s.read(cx, to, until) }
fn main(){}
