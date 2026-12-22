#![allow(unused)]
fn main(){
use carrick_ladder::{fake_cpu::Fake, toy::Refusal};
use carrick_sync::*;
fn f(gate: &Gate<Clock, ObjectL, Fake>, at: &mut At<Top>, me: &Current<Fake>) -> Result<(), Refusal> {
Ok(gate.wait(at, me, Instant(1), Until::default())?)
}
    
}
