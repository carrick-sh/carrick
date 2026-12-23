//! Ranges of user addresses.
use carrick_arch::{PAGE, Pages, UserVa, VaRange};

/// Two ranges meet if there is a page that both have. It's tried for each pair of short ones, with none too,
/// at both ends of the user half.
#[test]
fn ranges_meet_where_both_have_a_page() {
    let last = UserVa::END / PAGE as u64;
    for from in [0, last - 5] {
        let all =
            (from..from + 5).flat_map(|start| (0..=from + 5 - start).map(move |n| (start, n)));
        let range = |(start, pages): (u64, u64)| VaRange {
            start: UserVa::new(start * PAGE as u64).unwrap(),
            pages: Pages(pages as usize),
        };
        for a in all.clone() {
            assert_eq!(range(a).end(), (a.0 + a.1) * PAGE as u64);
            for b in all.clone() {
                let both = (a.0..a.0 + a.1).any(|page| (b.0..b.0 + b.1).contains(&page));
                assert_eq!(range(a).meets(range(b)), both, "{a:?} and {b:?}");
            }
        }
    }
}
