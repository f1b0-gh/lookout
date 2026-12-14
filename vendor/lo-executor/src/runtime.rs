//! Bounded async component execution, with every external import trapped.
use wasmtime::{component::Linker, Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

/// Host-selected engine deployment. Neither variant provides process isolation
/// or task authority. Selection must precede admission; errors never switch it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Profile {
    #[default]
    Local,
    /// Copy initial memory rather than creating memfd-backed COW images. The
    /// caller supplies outer containment, native budgets and process supervision.
    OuterSandbox,
}

/// Low-level trusted-host engine configuration. Its caller owns native engine
/// and compilation budgets. `Package`/`TypedPackage` share admission for 32 live
/// packages; untrusted components use the OS-confined `WorkerPackage` APIs.
pub fn engine() -> Result<Engine, String> {
    engine_with_profile(Profile::Local)
}

/// Explicit deployment choice with the same component, fuel and guest bounds.
pub fn engine_with_profile(profile: Profile) -> Result<Engine, String> {
    let mut config = Config::new();
    config
        .wasm_component_model(true)
        .wasm_component_model_async(true)
        .concurrency_support(true)
        .consume_fuel(true)
        .memory_init_cow(profile == Profile::Local)
        .memory_reservation(8 * 1024 * 1024)
        .memory_guard_size(64 * 1024)
        .max_wasm_stack(256 * 1024);
    Engine::new(&config).map_err(|e| e.to_string())
}

pub(crate) fn limits() -> StoreLimits {
    StoreLimitsBuilder::new()
        .memory_size(8 * 1024 * 1024)
        .memories(4)
        .instances(8)
        .tables(8)
        .table_elements(4096)
        .build()
}

pub async fn execute(
    engine: &Engine,
    component: &wasmtime::component::Component,
    export: &str,
    records: String,
) -> Result<String, String> {
    execute_with_component_profile(
        engine,
        component,
        export,
        records,
        crate::ComponentProfile::StandardV1,
    )
    .await
}

pub(crate) async fn execute_with_component_profile(
    engine: &Engine,
    component: &wasmtime::component::Component,
    export: &str,
    records: String,
    profile: crate::ComponentProfile,
) -> Result<String, String> {
    let _execution = crate::admission::EXECUTIONS.acquire()?;
    if records.len() > profile.input_bytes() {
        return Err("input_budget".into());
    }
    let mut linker = Linker::<StoreLimits>::new(engine);
    linker
        .define_unknown_imports_as_traps(component)
        .map_err(|e| e.to_string())?;
    let mut store = Store::new(engine, limits());
    store.limiter(|state| state);
    store.set_fuel(profile.fuel()).map_err(|e| e.to_string())?;
    let instance = linker
        .instantiate_async(&mut store, component)
        .await
        .map_err(|e| e.to_string())?;
    let function = instance
        .get_typed_func::<(String,), (Result<String, String>,)>(&mut store, export)
        .map_err(|e| e.to_string())?;
    let result = store
        .run_concurrent(async |access| function.call_concurrent(access, (records,)).await)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?
        .0;
    if result.as_ref().map_or_else(|e| e.len(), |s| s.len()) > profile.output_bytes() {
        return Err("output_budget".into());
    }
    result
}
