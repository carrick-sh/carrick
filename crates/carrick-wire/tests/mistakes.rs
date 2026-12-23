//! What a crate's lists of mistakes hold once they are joined.
mod lists {
    pub mod first {
        carrick_wire::mistakes! {
            /// The first of all.
            One => ["a-crate a_test" says "one"];
            /// Another one in the same list.
            Two => ["a-crate a_test" says "two"];
        }
    }
    pub mod last {
        carrick_wire::mistakes! {
            /// It would get lost if a join forgot its last list.
            Three => ["a-crate a_test" says "three"];
        }
    }
    carrick_wire::mistakes_of!(first, last);
}

#[test]
fn a_join_has_all_of_each_list() {
    let all = lists::MISTAKES.concat();
    let all: Vec<_> = all.iter().map(|one| (one.list, one.name)).collect();
    assert_eq!(
        all,
        [
            ("mistakes::lists::first", "mistakes::One"),
            ("mistakes::lists::first", "mistakes::Two"),
            ("mistakes::lists::last", "mistakes::Three"),
        ]
    );
}
