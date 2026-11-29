//! Native PostgreSQL/HTTP-FDW observations and original enrollment contracts.
//! These primitives grant no analyst access; a trusted executor must hold the
//! original request, business, enrolled source and delivery authority.
pub mod control_plan;
pub mod native_clickhouse;
pub mod native_policy_schema;
pub mod native_postgres;
pub mod native_wildcard;
mod route;

mod guard_metrics;
pub mod iceberg_catalog;

static FIXTURE_OBSERVATION_TIMEOUT: std::sync::OnceLock<std::time::Duration> =
    std::sync::OnceLock::new();

/// Set the process-wide metadata I/O budget once at startup in a disposable
/// native qualification. Individual queries and releases retain their own deadlines.
pub fn set_qualification_observation_timeout(seconds: u64) -> Result<(), &'static str> {
    if !(3..=15).contains(&seconds) {
        return Err("Native qualification observation budget must be 3 through 15 seconds");
    }
    let timeout = std::time::Duration::from_secs(seconds);
    if *FIXTURE_OBSERVATION_TIMEOUT.get_or_init(|| timeout) != timeout {
        return Err("Native qualification observation budget was already fixed");
    }
    Ok(())
}

fn observation_timeout(default: std::time::Duration) -> std::time::Duration {
    FIXTURE_OBSERVATION_TIMEOUT
        .get()
        .copied()
        .unwrap_or(default)
}
