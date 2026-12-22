#![allow(unused)]
fn main(){
use carrick_ladder::fake_cpu::Fake;
use carrick_mem::{Pool, Ref};
use carrick_sync::*;
fn f(gate: &Gate<Clock, ObjectL, Fake>, pool: &Pool<u32>, at: &mut At<Top>) {
gate.with(at, |_, at| Ref::new(at, pool, 7).is_ok());
}
let _: fn(&_, &_, &mut At<Top>) = f;
    
}
