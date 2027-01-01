#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#[cfg(test)]
use state::users::tests::{fail, require};
mod config;
mod native;
mod native_probe;
mod native_source;
mod placement;
mod security_events;
mod site_alerts;
mod state;
mod tls;
use config::{Config, private_read};
use lo_gnap_db::StoreClock;
use std::{path::PathBuf, sync::Arc};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let command = args.next().ok_or_else(usage)?;
    let path = PathBuf::from(args.next().ok_or_else(usage)?);
    if args.next().is_some() {
        return Err(usage().into());
    }
    if let Some(
        command @ ("holder-key" | "holder-enroll" | "holder-renew" | "holder-agent"
        | "holder-query"),
    ) = command.to_str()
    {
        return site_alerts::commissioning::run(command, &path);
    }
    if command == "probe-native" {
        let runtime = lookout_access::runtime()?;
        return runtime.block_on(runtime.spawn(async move { native_probe::run(&path).await }))?;
    }
    if command == "demo-release" {
        let runtime = lookout_access::runtime()?;
        return runtime
            .block_on(runtime.spawn(async move { state::demo_control::run(&path).await }))?;
    }
    let config: Config = serde_json::from_slice(&private_read(&path)?)?;
    config.validate()?;
    let runtime = lookout_access::runtime_with_workers(config.capacity.workers)?;
    runtime.block_on(runtime.spawn(async move {
        match command.to_str() {
            Some("init") => state::init(&config).await,
            Some("browser-users") => state::users::command(&config).await,
            Some("provision-users") => state::users::provision(&config).await,
            Some("migrate") => migrate(&config).await,
            Some("serve") => serve(config).await,
            _ => Err(usage().into()),
        }
    }))?
}
fn usage() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "usage: lookout-server <init|migrate|provision-users|browser-users|serve|probe-native|demo-release|holder-key|holder-enroll|holder-renew|holder-agent|holder-query> /absolute/private/config.json",
    )
}
async fn migrate(config: &Config) -> Result<()> {
    let pg: tokio_postgres::Config = config.database.parse()?;
    let (mut client, connection) = pg.connect(tokio_postgres::NoTls).await?;
    let driver = tokio::spawn(connection);
    let result = lookout_store::migrate(&mut client).await;
    drop(client);
    driver.await??;
    result?;
    eprintln!("Investigation schema migrated");
    Ok(())
}
fn lock_state(config: &Config) -> Result<std::fs::File> {
    config::private_directory(&config.state)?;
    config::private_directory(&config.state.join("gnap"))?;
    let lock_path = config.state.join("owner.lock");
    private_read(&lock_path)?;
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(lock_path)?;
    lock.try_lock()?;
    Ok(lock)
}
async fn serve(config: Config) -> Result<()> {
    let lock = lock_state(&config)?;
    let config = Arc::new(config);
    let material = Arc::new(state::Material::load(&config)?);
    let policy = lo_gnap_policy::SharedPolicy::new(
        lo_gnap_policy::PolicySnapshot::from_document(&private_read(&config.policy)?)?,
        lo_gnap_db::SystemClock.now()?,
    )?;
    let provider = lookout_auth::OidcProvider::discover(config.oidc()?).await?;
    let auth = Arc::new(lookout_auth::BrowserAuth::new(
        provider,
        Arc::new(|| {
            lo_gnap_db::SystemClock
                .now()
                .map_err(|_| lookout_auth::Error::Clock)
        }),
        config.capacity.sessions,
    )?);
    let tls = tls::acceptor(&config)?;
    let site = lookout_api::StaticSite::load(&config.site)?;
    let pg: tokio_postgres::Config = config.database.parse()?;
    let database = lookout_api::Database::loopback(
        lookout_executor::CaseDatabase::loopback(pg.clone())?.address(),
        pg,
    )?;
    let replay = Arc::new(material.configured_store(&config, false).await?);
    let mut stores = state::users::Stores::new(replay.clone(), &config);
    let result: Result<()> = async {
        let mut admin = state::users::Admin::open(
            config.clone(),
            material.clone(),
            auth.clone(),
            policy,
            &mut stores,
        )
        .await?;
        let host = admin.hosts.clone();
        let mut service = lookout_api::Service::new(auth, host, database)
            .with_capacity(config.capacity.requests, config.capacity.http_connections)?
            .with_site(site);
        if config.site_alerts_staging_file.is_some() {
            service = service.with_staged_site_alerts();
        }
        if let Some(path) = &config.site_alerts_file {
            service = match site_alerts::load(path, &config, replay.clone())? {
                site_alerts::LoadedSite::Account(site) => service.with_site_alerts(site),
                site_alerts::LoadedSite::Reviewed(site) => service.with_reviewed_site(site),
            };
        }
        if let Some(path) = &config.security_events_file {
            service = service.with_security_events(security_events::load(
                path,
                &config.origin,
                &config.resource,
            )?);
        }
        if let Some(path) = &config.generation_file {
            let generation: lookout_generation::GenerationConfig =
                serde_json::from_slice(&private_read(path)?)
                    .map_err(|_| "invalid private generation configuration")?;
            let generation = lookout_generation::GenerationService::from_config(generation)
                .map_err(|_| "generation deployment could not be admitted")?;
            service = service.with_generation(generation);
        }
        let http = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let upstream = http.local_addr()?;
        let https = tokio::net::TcpListener::bind(config.listen).await?;
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let native_owner = if let Some(path) = &config.source_file {
            let source = native::prepare(path, &config.state.join("gnap")).await?;
            service = service
                .with_data_policy(source.policy)
                .with_queries(source.queries);
            Some(source.owner)
        } else {
            None
        };
        if let Some(path) = &config.hunts_file {
            service = service.with_hunts(serde_json::from_slice(&private_read(path)?)?)?;
        }
        let service = Arc::new(service);
        let (stop_http, http_stopped) = tokio::sync::oneshot::channel();
        let (stop_tls, tls_stopped) = tokio::sync::oneshot::channel();
        let http_timeout = service.connection_timeout();
        let mut http_task = tokio::spawn(service.serve(http, async {
            let _ = http_stopped.await;
        }));
        let mut tls_task = tokio::spawn(tls::serve(
            https,
            upstream,
            tls,
            http_timeout,
            config.capacity.https_connections,
            tls_stopped,
        ));
        eprintln!(
            "Lookout ready at {} (native query source: {})",
            config.origin,
            if native_owner.is_some() {
                "configured"
            } else {
                "not configured"
            }
        );
        let outcome: Result<()> = loop {
            tokio::select! {
                socket = admin.accept() => match socket {
                    Ok(stream) => if let Err(error) = admin.exchange(stream, &mut stores).await {
                        break Err(error);
                    },
                    Err(error) => break Err(error.into()),
                },
                result = tokio::signal::ctrl_c() => break result.map_err(Into::into),
                _ = term.recv() => break Ok(()),
                result = &mut http_task => break match result {
                    Ok(r) => r.map_err(Into::into),
                    Err(e) => Err(e.into()),
                },
                result = &mut tls_task => break match result {
                    Ok(r) => r.map_err(Into::into),
                    Err(e) => Err(e.into()),
                },
            }
        };
        let _ = stop_tls.send(());
        let _ = stop_http.send(());
        let (tls_shutdown, http_shutdown) = tokio::join!(
            async {
                if !tls_task.is_finished() {
                    tls_task.await??;
                }
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            },
            async {
                if !http_task.is_finished() {
                    http_task.await??;
                }
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            }
        );
        let native_close = match native_owner {
            Some(owner) => owner.close().await,
            None => Ok(()),
        };
        outcome?;
        tls_shutdown?;
        http_shutdown?;
        native_close?;
        Ok(())
    }
    .await;
    let replay_close = stores.close().await;
    drop(lock);
    result?;
    replay_close?;
    Ok(())
}
