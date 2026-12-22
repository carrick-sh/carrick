#![allow(unused)]
fn main(){
use carrick_ladder::fake_cpu::Fake;
use carrick_sync::*;
fn f(object: &Gate<Clock, ObjectL, Fake>, pages: &Gate<Clock, PagesL, Fake>, at: &mut At<Top>) {
pages.with(at, |_, at| object.with(at, |_, _| ()))
}
let _: fn(&_, &_, &mut At<Top>) = f;
    
}
