use super::Error;
use crate::native_postgres::{
    AdoptionObservation, ExpectedAdoption, Observation, observe, observe_adoption,
};
use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, SyncSender},
    },
    time::Duration,
};
use tokio_postgres::{Client, Config, NoTls, config::Host};

const IO: Duration = Duration::from_secs(2);
const RESPONSE: Duration = Duration::from_millis(2500);
type Reply = SyncSender<Result<AdoptionObservation, Error>>;
pub(super) struct Worker {
    sender: SyncSender<Reply>,
    failed: AtomicBool,
}

struct Profile {
    query_id: String,
    sql_sha256: String,
    schema: String,
    table: String,
    relation_oid: u32,
    policy: String,
    role: String,
    using_expression: String,
}
impl Profile {
    fn copy(p: &ExpectedAdoption<'_>) -> Result<Self, Error> {
        // Bound before copying any trusted host input into the observer thread.
        p.validate()?;
        Ok(Self {
            query_id: p.query_id.into(),
            sql_sha256: p.sql_sha256.into(),
            schema: p.schema.into(),
            table: p.table.into(),
            relation_oid: p.relation_oid,
            policy: p.policy.into(),
            role: p.role.into(),
            using_expression: p.using_expression.into(),
        })
    }
    fn expected(&self) -> ExpectedAdoption<'_> {
        ExpectedAdoption {
            query_id: &self.query_id,
            sql_sha256: &self.sql_sha256,
            schema: &self.schema,
            table: &self.table,
            relation_oid: self.relation_oid,
            policy: &self.policy,
            role: &self.role,
            using_expression: &self.using_expression,
        }
    }
}

async fn read(
    client: &mut Client,
    original: &Observation,
    profile: &Profile,
) -> Result<AdoptionObservation, Error> {
    tokio::time::timeout(IO, async {
        let tx = client.build_transaction().read_only(true).start().await?;
        let result = observe_adoption(&tx, original, &profile.expected()).await?;
        tx.rollback().await?;
        Ok(result)
    })
    .await?
}

impl Worker {
    pub(super) fn connect(
        mut config: Config,
        expected: &ExpectedAdoption<'_>,
    ) -> Result<(Self, AdoptionObservation), Error> {
        let [Host::Tcp(host)] = config.get_hosts() else {
            return Err("One numeric PostgreSQL TCP endpoint is required".into());
        };
        if host.parse::<IpAddr>().is_err() {
            return Err("Native observer DNS resolution is outside the qualified profile".into());
        }
        let role = config
            .get_user()
            .filter(|s| !s.is_empty() && s.len() <= 63 && !s.chars().any(char::is_control))
            .ok_or("Native metadata reader role is required")?
            .to_owned();
        let profile = Profile::copy(expected)?;
        config.application_name("soc-native-participant-observer");
        let (sender, receiver) = mpsc::sync_channel::<Reply>(1);
        let (ready, started) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("soc-postgres-observer".into())
            .spawn(move || {
                let run = || -> Result<(), Error> {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?;
                    let (mut client, original, initial) = runtime.block_on(async {
                        tokio::time::timeout(IO, async {
                            let (mut client, connection) = config.connect(NoTls).await?;
                            tokio::spawn(connection);
                            let tx = client.build_transaction().read_only(true).start().await?;
                            let original = observe(&tx, &role, &role).await?;
                            let initial =
                                observe_adoption(&tx, &original, &profile.expected()).await?;
                            tx.rollback().await?;
                            Ok::<_, Error>((client, original, initial))
                        })
                        .await?
                    })?;
                    if ready.send(Ok(initial)).is_err() {
                        return Ok(());
                    }
                    while let Ok(reply) = receiver.recv() {
                        let result = runtime.block_on(read(&mut client, &original, &profile));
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
            .recv_timeout(RESPONSE)
            .map_err(|_| "Native observer startup timed out or failed")??;
        Ok((
            Self {
                sender,
                failed: AtomicBool::new(false),
            },
            initial,
        ))
    }

    pub(super) fn current(&self) -> Result<AdoptionObservation, Error> {
        if self.failed.load(Ordering::Acquire) {
            return Err("Native observer is closed".into());
        }
        let (reply, result) = mpsc::sync_channel(1);
        let receive = || -> Result<AdoptionObservation, Error> {
            self.sender
                .try_send(reply)
                .map_err(|_| "Native observer is busy or disconnected")?;
            result
                .recv_timeout(RESPONSE)
                .map_err(|_| "Native observer timed out or failed")?
        };
        let value = receive();
        if value.is_err() {
            self.failed.store(true, Ordering::Release);
        }
        value
    }
}
