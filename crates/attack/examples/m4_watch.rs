use carrick_sync::*; use carrick_ladder::fake_cpu::Fake;
fn main(){ fn both<T: Send + Sync>() {} both::<Watch<'static, Clock, ObjectL, Fake>>(); }
