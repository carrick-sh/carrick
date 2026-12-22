//! The same thin wrappers for the model's atomics and for real ones.
macro_rules! atoms { ($($std:ident)::+, $($cell:ident)::+, $with:ident) => {
    pub struct Word($($std)::+::AtomicU64);
    impl AtomU64 for Word {
        fn new(v: u64) -> Self {
            Word($($std)::+::AtomicU64::new(v))
        }
        fn load(&self, o: Ordering) -> u64 {
            self.0.load(o)
        }
        fn store(&self, v: u64, o: Ordering) {
            self.0.store(v, o)
        }
        fn cas(&self, a: u64, b: u64, ok: Ordering, err: Ordering) -> Result<u64, u64> {
            self.0.compare_exchange(a, b, ok, err)
        }
    }
    pub struct Ptr<T>($($std)::+::AtomicPtr<T>);
    impl<T> AtomPtr<T> for Ptr<T> {
        fn new(v: *mut T) -> Self {
            Ptr($($std)::+::AtomicPtr::new(v))
        }
        fn load(&self, o: Ordering) -> *mut T {
            self.0.load(o)
        }
        fn store(&self, v: *mut T, o: Ordering) {
            self.0.store(v, o)
        }
    }
    pub struct Mem<T>($($cell)::+<T>);
    impl<T> Slot<T> for Mem<T> {
        fn new(v: T) -> Self {
            Mem($($cell)::+::new(v))
        }
        fn with<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            $with!(self.0, f)
        }
    }
} }
