//! What the names, flags and values of extended attributes mean. Real Linux says the same in the record `file_attributes`.
use carrick_linux_abi::{
    AttributeSpace, Called, FileCapabilities, FromArg, KeptCapabilities, PutAttribute,
};
use carrick_wire::bytes_of;

#[test]
fn a_name_says_whose_it_is() {
    use AttributeSpace::{Acl, Capability, Security, Trusted, Unknown, User};
    for (name, space) in [
        ("user.name", User(Called::Something)),
        ("user.", User(Called::Nothing)),
        ("trusted.name", Trusted),
        ("trusted.", Trusted),
        ("security.name", Security(Called::Something)),
        ("security.", Security(Called::Nothing)),
        ("security.capability", Capability),
        ("security.capability2", Security(Called::Something)),
        ("system.posix_acl_access", Acl),
        ("system.posix_acl_default", Acl),
        ("system.posix_acl_accessx", Unknown),
        ("user", Unknown),
        ("User.name", Unknown),
        ("userx.name", Unknown),
        ("", Unknown),
    ] {
        assert_eq!(AttributeSpace::of(name.as_bytes()), space, "{name}")
    }
}
#[test]
fn only_two_flags_mean_something() {
    let flags =
        |raw| PutAttribute::from_arg(raw).map(|it| (it.only_a_new_one, it.only_one_that_is_there));
    let all = [0, 1, 2, 3, 4, 5, 1 << 32].map(flags);
    let (neither, no) = (Some((false, false)), None);
    let (one, other, both) = (Some((true, false)), Some((false, true)), Some((true, true)));
    assert_eq!(all, [neither, one, other, both, no, no, neither]);
}
/// As real Linux takes them.
#[test]
fn capabilities_have_two_shapes() {
    let its = |version: u32, root: &[u32]| {
        let mut all = version.to_le_bytes().to_vec();
        for set in [1u32, 2, 3, 4].iter().chain(root) {
            all.extend(set.to_le_bytes())
        }
        all
    };
    let kept = |value: &[u8]| FileCapabilities::kept(value);
    let same = Some(KeptCapabilities::AsTheyAre);
    assert_eq!(kept(&[]), same);
    for at_once in [0, 1] {
        let second = its(0x0200_0000 | at_once, &[]);
        assert_eq!(kept(&second), same);
        assert_eq!(kept(&its(0x0300_0000 | at_once, &[5])), same);
        let Some(KeptCapabilities::AsTheSecondVersion(now)) =
            kept(&its(0x0300_0000 | at_once, &[0]))
        else {
            panic!("the first root's own is the second version")
        };
        assert_eq!(bytes_of(&now), second);
    }
    for bad in [
        its(0x0100_0000, &[]),
        its(0x0200_0002, &[]),
        its(0x0280_0000, &[]),
        its(0x0200_0000, &[0]),
        its(0x0300_0000, &[]),
        its(0x0300_0000, &[0, 0]),
        its(0x0400_0000, &[]),
        its(0x0200_0000, &[])[..19].to_vec(),
        vec![0; 4],
    ] {
        assert_eq!(kept(&bad), None, "{bad:?}")
    }
}
