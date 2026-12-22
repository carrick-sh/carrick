fn main() {
    carrick_wire::record! { struct A { r#type: u32, end: u32 } struct B { a: A, b: [A; 2] } }
    let a = A { r#type: 1, end: 2 };
    println!("{:?}", carrick_wire::bytes_of(&B { a, b: [a; 2] }));
}
