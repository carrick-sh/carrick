//! `code.rs` alone. They aren't in that file, because `model.rs` compiles it once more.
use crate::{
    code::{Code, Open},
    domains::AuthenticatedGpa,
    everyone::Everyone,
};

fn frame(raw: u64) -> AuthenticatedGpa {
    AuthenticatedGpa::from_authenticated_raw(raw)
}

/// The first one makes a page into code. The second finds that it isn't finished, and has to wait as well.
#[test]
fn whoever_finds_a_page_half_way_waits_too() {
    let code = Code::new(1);
    let page = frame(0x5000);
    assert!(!code.is_code(page));
    assert_eq!(code.open(page), Open::Becoming(1));
    assert_eq!(
        code.open(page),
        Open::HalfWay(1),
        "only the first one waits"
    );
    assert!(code.is_code(page), "a store has to come here from now on");
    assert!(!code.is_still(page, 1), "nobody may run it yet");
    code.became(page, 1);
    assert_eq!(code.open(page), Open::Code(1));
    assert!(code.is_still(page, 1));
}

#[test]
fn an_old_translation_is_gone_before_the_store() {
    let (code, everyone) = (Code::new(1), Everyone::default());
    let (page, other) = (frame(0x5000), frame(0x6000));
    for page in [page, other] {
        assert_eq!(code.open(page), Open::Becoming(1));
        code.became(page, 1);
    }
    let epoch = code.epoch();
    let changing = code.change([Some(page), None]);
    assert!(!code.is_still(page, 1) && code.is_still(other, 1));
    assert_eq!(code.epoch(), epoch + 1);
    assert_eq!(code.open(page), Open::Changing);
    code.changed(changing, &everyone);
    assert_eq!(code.open(page), Open::Code(2));
    assert!(code.is_still(page, 2));
}

/// Two store to one page at once, and it is code again only when both have done it.
#[test]
fn a_page_waits_for_every_store() {
    let (code, everyone) = (Code::new(1), Everyone::default());
    let page = frame(0x5000);
    assert_eq!(code.open(page), Open::Becoming(1));
    let (one, two) = (
        code.change([Some(page), None]),
        code.change([None, Some(page)]),
    );
    code.changed(one, &everyone);
    assert!(code.is_changing(page));
    code.changed(two, &everyone);
    // The stores went on while somebody waited to make it into code. That doesn't have to begin again.
    assert_eq!(code.open(page), Open::HalfWay(1));
    code.became(page, 1);
    assert_eq!(code.open(page), Open::Code(3));
}

#[test]
fn a_page_that_is_gone_comes_back_as_another() {
    let code = Code::new(1);
    let page = frame(0x5000);
    assert_eq!(code.open(page), Open::Becoming(1));
    code.became(page, 1);
    let epoch = code.epoch();
    code.forget(0..0x5000);
    assert_eq!(code.epoch(), epoch, "it wasn't among them");
    code.forget(0x5000..0x6000);
    assert!(!code.is_code(page) && !code.is_still(page, 1));
    assert_eq!(code.epoch(), epoch + 1);
    assert_eq!(code.open(page), Open::Becoming(2));
    // Whoever began before it went has waited for the wrong thing.
    code.became(page, 1);
    assert_eq!(code.open(page), Open::HalfWay(2));
}

/// 0 means that nobody can rely on the count, so it must stay there.
#[test]
fn a_count_that_runs_out_matches_nothing() {
    let code = Code::new(u64::MAX - 1);
    let count = || {
        code.count();
        code.epoch()
    };
    assert_eq!([count(), count(), count()], [u64::MAX, 0, 0]);
}
