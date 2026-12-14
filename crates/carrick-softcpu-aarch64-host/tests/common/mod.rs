use carrick_runtime::vcpu_loop::executor::carrier::soft_a64::{RootLaunch, run_soft_a64_root};
use carrick_softcpu_aarch64_host::{
    SoftAarch64Engine, SoftProcessRun, SoftSingleProcessConfig, SpawnExecutor,
};

pub fn run_pool<X>(
    config: &SoftSingleProcessConfig<'_>,
    executor: X,
    setup: impl FnOnce(&mut SoftAarch64Engine<X>) -> Result<(), String>,
) -> Result<SoftProcessRun<X>, String>
where
    X: SpawnExecutor<Error: std::fmt::Debug, Code: Send + Sync> + Send + 'static,
{
    let (run, metrics) = run_soft_a64_root(config, RootLaunch::for_test(executor, setup))?;
    assert!(
        metrics.executor_entries > 0,
        "soft root never entered the pool"
    );
    Ok(run)
}
