#![allow(unused)]
fn main(){
use carrick_ladder::fake_cpu::Fake;
use carrick_sync::*;
fn f(a: &Gate<Clock, ObjectL, Fake>, b: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>, me: &Current<Fake>) {
a.with(at, |_, at| b.wait(at, me, Instant(1), Until::default()).is_ok());
}
let _: fn(&_, &_, &mut At<Top>, &Current<Fake>) = f;
    
}
