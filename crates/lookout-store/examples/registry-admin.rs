//! Local trusted host console. The operating system controls access to both the
//! PostgreSQL credentials and the configured actor identity.
use lookout_store::{
    Store,
    registry::{
        AnalystProposal, Decision, ExceptionDecision, ExceptionRevision, MAX_PACKAGE_BYTES,
        RegistryError, Scope, SiteQualification,
    },
};
use serde::Serialize;
use std::{
    env, fmt,
    fs::File,
    io::{self, Read, Write},
    num::ParseIntError,
    process::ExitCode,
};
use tokio_postgres::NoTls;

const USAGE: &str = "Commands\n  migrate\n  analyst-propose <key> <registry-generation> <analyst-proposal.json>\n  qualify-proposal <key> <registry-generation> <qualification.json>\n  propose <key> <registry-generation> <revision.json>\n  approve|revoke <tenant> <key> <registry-generation> <id> <revision>\n  snapshot <tenant> <environment> <pipeline> <lease-seconds>\n  desire <key> <desired-generation> <package.json>\n  status <tenant> <environment> <pipeline>\n  ack <tenant> <environment> <pipeline> <key> <desired-generation> <package-id>\n  restore <tenant> <environment> <pipeline> <key> <desired-generation> <package-id>\n  retained <tenant> <environment> <pipeline> <package-id>";

#[derive(Debug)]
enum CliError {
    Arguments,
    Environment(&'static str, env::VarError),
    Number(ParseIntError),
    Io(io::Error),
    Json(serde_json::Error),
    Database(tokio_postgres::Error),
    Migration(lookout_store::Error),
    Registry(RegistryError),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arguments => f.write_str(USAGE),
            Self::Environment(name, error) => write!(f, "{name}: {error}"),
            Self::Number(error) => write!(f, "Expected an integer: {error}"),
            Self::Io(error) => write!(f, "Registry file or output: {error}"),
            Self::Json(error) => write!(f, "Registry JSON: {error}"),
            Self::Database(error) => write!(f, "Database connection: {error}"),
            Self::Migration(error) => write!(f, "Migration: {error}"),
            Self::Registry(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Arguments => None,
            Self::Environment(_, error) => Some(error),
            Self::Number(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::Database(error) => Some(error),
            Self::Migration(error) => Some(error),
            Self::Registry(error) => Some(error),
        }
    }
}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for CliError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<RegistryError> for CliError {
    fn from(error: RegistryError) -> Self {
        Self::Registry(error)
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{error}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), CliError> {
    let args = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| CliError::Arguments))
        .collect::<Result<Vec<_>, _>>()?;
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    if matches!(args.as_slice(), ["--help" | "-h"]) {
        writeln!(io::stdout().lock(), "{USAGE}")?;
        return Ok(());
    }

    let url = setting("LOOKOUT_DATABASE_URL")?;
    let (mut client, connection) = tokio_postgres::connect(&url, NoTls)
        .await
        .map_err(CliError::Database)?;
    tokio::spawn(connection);
    if args.as_slice() == ["migrate"] {
        return lookout_store::migrate(&mut client)
            .await
            .map_err(CliError::Migration);
    }
    let actor = setting("LOOKOUT_REGISTRY_ACTOR")?;
    let mut store = Store::new(client);
    match args.as_slice() {
        ["analyst-propose", key, expected, path] => {
            let command: AnalystProposal = serde_json::from_slice(&read_bounded(path)?)?;
            print_json(
                &store
                    .propose_from_disposition(&actor, key, number(expected)?, &command)
                    .await?,
            )
        }
        ["qualify-proposal", key, expected, path] => {
            let report: SiteQualification = serde_json::from_slice(&read_bounded(path)?)?;
            print_json(
                &store
                    .record_site_qualification(&actor, key, number(expected)?, &report)
                    .await?,
            )
        }
        ["propose", key, expected, path] => {
            let revision = ExceptionRevision::from_json(&read_bounded(path)?)?;
            print_json(
                &store
                    .propose_exception(&actor, key, number(expected)?, &revision)
                    .await?,
            )
        }
        [
            operation @ ("approve" | "revoke"),
            tenant,
            key,
            expected,
            id,
            revision,
        ] => {
            let command = ExceptionDecision {
                tenant: (*tenant).into(),
                id: (*id).into(),
                revision: number(revision)?,
                decision: if *operation == "approve" {
                    Decision::Approve
                } else {
                    Decision::Revoke
                },
            };
            print_json(
                &store
                    .decide_exception(&actor, key, number(expected)?, &command)
                    .await?,
            )
        }
        ["snapshot", tenant, environment, pipeline, lease] => print_json(
            &store
                .registry_snapshot(
                    &actor,
                    &scope(tenant, environment, pipeline),
                    number(lease)?,
                )
                .await?,
        ),
        ["desire", key, expected, path] => {
            let bytes = read_bounded(path)?;
            print_json(
                &store
                    .desire_package(&actor, key, number(expected)?, &bytes)
                    .await?,
            )
        }
        ["status", tenant, environment, pipeline] => print_json(
            &store
                .registry_status(&actor, &scope(tenant, environment, pipeline))
                .await?,
        ),
        [
            "ack",
            tenant,
            environment,
            pipeline,
            key,
            desired,
            package_id,
        ] => print_json(
            &store
                .acknowledge_package(
                    &actor,
                    key,
                    number(desired)?,
                    &scope(tenant, environment, pipeline),
                    package_id,
                )
                .await?,
        ),
        [
            "restore",
            tenant,
            environment,
            pipeline,
            key,
            expected,
            package_id,
        ] => print_json(
            &store
                .restore_package(
                    &actor,
                    key,
                    number(expected)?,
                    &scope(tenant, environment, pipeline),
                    package_id,
                )
                .await?,
        ),
        ["retained", tenant, environment, pipeline, package_id] => {
            let bytes = store
                .retained_package(&actor, &scope(tenant, environment, pipeline), package_id)
                .await?;
            Ok(io::stdout().lock().write_all(&bytes)?)
        }
        _ => Err(CliError::Arguments),
    }
}

fn scope(tenant: &str, environment: &str, pipeline: &str) -> Scope {
    Scope {
        tenant: tenant.into(),
        environment: environment.into(),
        pipeline: pipeline.into(),
    }
}

fn setting(name: &'static str) -> Result<String, CliError> {
    env::var(name).map_err(|error| CliError::Environment(name, error))
}

fn number(value: &str) -> Result<i64, CliError> {
    value.parse().map_err(CliError::Number)
}

fn read_bounded(path: &str) -> Result<Vec<u8>, CliError> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take((MAX_PACKAGE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(CliError::Registry(RegistryError::Invalid(
            "registry file size",
        )));
    }
    Ok(bytes)
}

fn print_json(value: &impl Serialize) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    serde_json::to_writer(&mut stdout, value)?;
    Ok(stdout.write_all(b"\n")?)
}
