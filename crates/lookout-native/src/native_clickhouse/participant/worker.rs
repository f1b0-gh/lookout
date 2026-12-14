use crate::{
    native_clickhouse::{
        ExpectedAdoption, NativeEvidence, PolicyTarget, ProcessObserver,
        evidence::observe_source,
        source::{RuntimeSource, Source},
    },
    native_postgres,
};
use lo_control::cas::Error;
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    time::Duration,
};
use tokio_postgres::{Client, Config, NoTls, config::Host};

#[cfg(test)]
mod tests;

const IO: Duration = Duration::from_secs(3);
fn response_timeout() -> Duration {
    crate::observation_timeout(IO) + Duration::from_millis(500)
}
type Reply = SyncSender<Result<NativeEvidence, Error>>;
pub(super) struct Worker {
    sender: SyncSender<Reply>,
    failed: AtomicBool,
}
struct Profile {
    query_id: String,
    query: String,
    command_user: String,
    target: PolicyTarget,
    policy: String,
    policy_id: String,
    role: String,
    select_filter: String,
}
impl Profile {
    fn copy(p: &ExpectedAdoption<'_>) -> Result<Self, Error> {
        if [
            (p.query_id, 128),
            (p.query, 16384),
            (p.command_user, 63),
            (p.policy, 63),
            (p.policy_id, 36),
            (p.role, 63),
            (p.select_filter, 4096),
        ]
        .iter()
        .any(|(s, n)| s.is_empty() || s.len() > *n || s.chars().any(char::is_control))
        {
            return Err("Invalid native observer expectation".into());
        }
        Ok(Self {
            query_id: p.query_id.into(),
            query: p.query.into(),
            command_user: p.command_user.into(),
            target: p.target,
            policy: p.policy.into(),
            policy_id: p.policy_id.into(),
            role: p.role.into(),
            select_filter: p.select_filter.into(),
        })
    }
    fn expected(&self) -> ExpectedAdoption<'_> {
        ExpectedAdoption {
            query_id: &self.query_id,
            query: &self.query,
            command_user: &self.command_user,
            target: self.target,
            policy: &self.policy,
            policy_id: &self.policy_id,
            role: &self.role,
            select_filter: &self.select_filter,
        }
    }
}
async fn read(
    client: &mut Client,
    profile: &Profile,
    source: &RuntimeSource,
    process: &ProcessObserver,
) -> Result<NativeEvidence, Error> {
    tokio::time::timeout(crate::observation_timeout(IO), async {
        let tx = client.build_transaction().read_only(true).start().await?;
        tx.batch_execute(&format!(
            "SET LOCAL search_path=pg_catalog; SET LOCAL row_security=on; SET LOCAL ROLE \"{}\"",
            profile.role.replace('"', "\"\"")
        ))
        .await?;
        let pg = native_postgres::observe(&tx, "soc_api", &profile.role).await?;
        let result = observe_source(
            &tx,
            &pg,
            source.source.origin(),
            &profile.expected(),
            source,
            process,
        )
        .await?;
        tx.rollback().await?;
        Ok(result)
    })
    .await?
}
impl Worker {
    pub(super) fn connect(
        mut config: Config,
        expected: &ExpectedAdoption<'_>,
        source: Source,
        process: ProcessObserver,
    ) -> Result<(Self, NativeEvidence), Error> {
        let [Host::Tcp(host)] = config.get_hosts() else {
            return Err("One numeric PostgreSQL TCP endpoint required".into());
        };
        if host.parse::<IpAddr>().is_err() || config.get_user() != Some("soc_api") {
            return Err("Restricted SOC numeric metadata connection required".into());
        }
        let profile = Profile::copy(expected)?;
        config.application_name("soc-native-remote-participant");
        let (sender, receiver) = mpsc::sync_channel::<Reply>(1);
        let (ready, started) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("soc-native-remote-observer".into())
            .spawn(move || {
                let run = || -> Result<(), Error> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    let (mut client, source, initial) = runtime.block_on(async {
                        tokio::time::timeout(crate::observation_timeout(IO), async {
                            let source = RuntimeSource::connect(source)?;
                            let (mut client, connection) = config.connect(NoTls).await?;
                            tokio::spawn(connection);
                            let initial = read(&mut client, &profile, &source, &process).await?;
                            Ok::<_, Error>((client, source, initial))
                        })
                        .await?
                    })?;
                    if ready.send(Ok(initial)).is_err() {
                        return Ok(());
                    }
                    while let Ok(reply) = receiver.recv() {
                        let result =
                            runtime.block_on(read(&mut client, &profile, &source, &process));
                        let failed = result.is_err();
                        if reply.send(result).is_err() || failed {
                            break;
                        }
                    }
                    Ok(())
                };
                if let Err(error) = run() {
                    let _ = ready.send(Err(error));
                }
            })?;
        let initial = started
            .recv_timeout(response_timeout())
            .map_err(|_| "Native observer startup timed out or failed")??;
        Ok((
            Self {
                sender,
                failed: AtomicBool::new(false),
            },
            initial,
        ))
    }
    pub(super) fn current(&self) -> Result<NativeEvidence, Error> {
        if self.failed.load(Ordering::Acquire) {
            return Err("Native observer is closed".into());
        }
        let (reply, result) = mpsc::sync_channel(1);
        let receive = || -> Result<NativeEvidence, Error> {
            self.sender
                .try_send(reply)
                .map_err(|_| "Native observer busy or disconnected")?;
            result
                .recv_timeout(response_timeout())
                .map_err(|_| "Native observer timed out or failed")?
        };
        // Keep this observation synchronous under its source fence, but let a
        // multi-thread API runtime drive other tasks while its worker waits.
        // The bounded receive and fail-closed result are unchanged. A
        // current-thread runtime cannot hand off its scheduler this way.
        let value = match tokio::runtime::Handle::try_current()
            .map(|handle| handle.runtime_flavor())
        {
            Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(receive),
            _ => receive(),
        };
        if value.is_err() {
            self.failed.store(true, Ordering::Release);
        }
        value
    }
}
