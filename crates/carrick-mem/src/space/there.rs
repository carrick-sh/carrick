//! Which pages of a space are in memory. Nobody brings one by asking.
use super::*;

/// Which of the first pages of a range are in memory: [`Mappings::which_are_there`].
pub struct AreThere {
    /// Bare: a count of pages, at most [`AreThere::MOST`].
    n: usize,
    each: [bool; AreThere::MOST],
    pub behind: Behind,
}
/// What comes behind those pages.
pub enum Behind {
    /// That was the whole range.
    Nothing,
    /// Nobody has looked at these yet.
    More(VaRange),
    /// Nothing is mapped at the next page, or the mapping there has only addresses.
    AHole,
}
impl AreThere {
    /// It looks at no more of them in one hold of the list.
    pub const MOST: usize = AT_ONCE;
    /// One after the other.
    pub fn each(&self) -> &[bool] {
        must(self.each.get(..self.n), "at most all of them")
    }
}
impl<S: Sys> Mappings<'_, S> {
    /// Which of the first pages in `range` are in memory? A page that came along with another one is, and so is each page of an image: all
    /// of that lies in memory from the start. A page of shared memory is as soon as anybody has touched it.
    pub fn which_are_there(
        &self,
        at: &mut At<'_, ChangeL>,
        me: &Current<'_, S>,
        range: VaRange,
    ) -> AreThere {
        let list = &self.space.layout;
        list.read(at, me, |layout, at| layout.which_are_there(at, range))
    }
}
impl<S: Sys> Layout<S> {
    fn which_are_there(&self, at: &mut At<'_, LayoutL>, range: VaRange) -> AreThere {
        let mut all = AreThere {
            n: 0,
            each: [false; AreThere::MOST],
            behind: Behind::AHole,
        };
        for (is_there, page) in all.each.iter_mut().zip(each_page(range)) {
            let Some((start, mapping)) = self.at(page) else {
                return all;
            };
            let before = Pages(index((page.get() - start.get()) / PAGE as u64));
            *is_there = match &mapping.what {
                Mapped::Reserved => return all,
                Mapped::Private(None) => self.front.has(page),
                Mapped::Shared(source) if !wrong!(OnlyItsOwnPagesAreThere) => {
                    source.is_there(at, before)
                }
                Mapped::Shared(_) => self.front.has(page),
                Mapped::Private(Some(_)) => !wrong!(AnImagesPagesArentThere),
            };
            all.n += 1
        }
        all.behind = behind(range, Pages(all.n)).map_or(Behind::Nothing, Behind::More);
        all
    }
}
impl<S: Sys> Front<S> {
    /// Whether the space has a page there.
    fn has(&self, page: UserVa) -> bool {
        !matches!(self.find(page), Found::NoBlock | Found::Nothing)
    }
}
