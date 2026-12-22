trait Neither<A> { fn ok() {} } struct IsSend; struct IsSync;
impl<T: ?Sized> Neither<()> for T {} impl<T: ?Sized + Send> Neither<IsSend> for T {} impl<T: ?Sized + Sync> Neither<IsSync> for T {}
use carrick_kernel::*; use carrick_sync::*; use carrick_ladder::fake_cpu::Fake; use carrick_machine::Seated;
fn main(){ // each line builds only if the type is neither `Send` nor `Sync`
    <ThisCpu<Fake> as Neither<_>>::ok(); <HostPort<Fake> as Neither<_>>::ok(); <At<Top> as Neither<_>>::ok(); <Current<Fake> as Neither<_>>::ok();
    <Seated as Neither<_>>::ok();
}
