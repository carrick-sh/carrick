#![allow(unused)]
fn main(){
use carrick_machine::*;
struct Movable { file: std::fs::File, seat: Seated }
fn f(cpu: Movable) {
std::thread::spawn(move || drop(cpu));
}
    
}
