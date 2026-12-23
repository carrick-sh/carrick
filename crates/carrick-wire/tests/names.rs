//! The name of a personality may come from whoever runs the program.
use carrick_wire::{NameTooLong, PersonalityName, bytes_of};

#[test]
fn a_name_has_room_for_sixteen_bytes() {
    let sixteen = "sixteen letters.";
    let name = PersonalityName::new(sixteen).unwrap();
    assert_eq!(bytes_of(&name), sixteen.as_bytes());
    assert_eq!(name, PersonalityName::of(b"sixteen letters."));

    // Padded with zeros. The last letter here is two bytes.
    let name = PersonalityName::new("toy\u{e9}").unwrap();
    assert_eq!(bytes_of(&name), b"toy\xc3\xa9\0\0\0\0\0\0\0\0\0\0\0");
    assert_eq!(PersonalityName::new("toy"), Ok(PersonalityName::of(b"toy")));

    for long in ["seventeen letters", &"a".repeat(1000)] {
        assert_eq!(PersonalityName::new(long), Err(NameTooLong), "{long}");
    }
}
