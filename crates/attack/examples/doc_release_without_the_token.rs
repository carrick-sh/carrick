#![allow(unused)]
fn main(){
use carrick_ladder::fake_cpu::Fake;
use carrick_kernel::{Loan, OldSpace};
use carrick_mem::Shootdown;
use carrick_sync::*;
fn f(pages: Shootdown<Fake>, space: OldSpace<Fake>, loan: Loan<Fake>, at: &mut At<Top>) {
pages.release(at);
space.release(at);
loan.release();
}
let _: fn(_, _, _, &mut At<Top>) = f;
    
}
