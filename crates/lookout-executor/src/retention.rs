//! Persist only an executor-created result, under its original request owner.
use crate::{Attempt, Completed, Driver, Result, socket};
use lookout_store::{CompletedQuery, Store};
use serde_json::json;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};
use tokio::{net::TcpStream, time::Instant};

/// Trusted investigation database; never supplied in a browser query.
pub struct CaseDatabase {
    config: tokio_postgres::Config,
    address: SocketAddr,
}
impl CaseDatabase {
    pub fn address(&self) -> SocketAddr {
        self.address
    }
    pub fn loopback(mut config: tokio_postgres::Config) -> Result<Self> {
        let [tokio_postgres::config::Host::Tcp(host)] = config.get_hosts() else {
            return Err("One numeric loopback case database endpoint required".into());
        };
        let ip: IpAddr = host.parse()?;
        let ports = config.get_ports();
        let port = ports.first().copied().unwrap_or(5432);
        if !ip.is_loopback()
            || port == 0
            || ports.len() > 1
            || config.get_user().is_none_or(str::is_empty)
            || config.get_dbname().is_none_or(str::is_empty)
        {
            return Err(
                "Case database requires an explicit loopback endpoint, user and database".into(),
            );
        }
        config.ssl_mode(tokio_postgres::config::SslMode::Disable);
        config.options("-c statement_timeout=6000 -c lock_timeout=2000 -c search_path=pg_catalog");
        Ok(Self {
            config,
            address: SocketAddr::new(ip, port),
        })
    }
    async fn retain(&self, completed: &Completed) -> Result<String> {
        let lease = &completed.lease;
        if lease.is_closed() || Instant::now() >= lease.work_deadline() {
            return Err(lookout_access::Error::Denied.into());
        }
        let request = lease.request_evidence();
        let issuer = request["owner"]["issuer"]
            .as_str()
            .ok_or("Missing original query issuer")?;
        let subject = request["owner"]["subject"]
            .as_str()
            .ok_or("Missing original query subject")?;
        let case = request["path"]
            .as_str()
            .and_then(|path| path.strip_prefix("/api/cases/"))
            .and_then(|path| path.strip_suffix("/queries"))
            .ok_or("Missing original query investigation")?;
        let receipt = &completed.receipt;
        let query = CompletedQuery {
            sql: receipt["sql"]
                .as_str()
                .ok_or("Missing executed query SQL")?
                .into(),
            // Preserve the whole protected receipt, including the exact request
            // digest, native observations, original authority and executed plan.
            source: receipt.clone(),
            policy: json!({"explanation":receipt["policy"], "inputs":receipt["policy_inputs"]}),
            scope: json!({"from":receipt["from"], "to":receipt["to"], "scopes":receipt["scopes"]}),
            rows: completed.rows.clone(),
            complete: true,
        };
        // Closed login phase: only the fixed trusted PostgreSQL startup
        // exchange is allowed here. No client, SQL or callback escapes.
        let phase = Arc::new(AtomicU8::new(socket::PREPARATION));
        let stream = TcpStream::connect(self.address).await?;
        let stream = socket::Socket::new(stream, lease.clone(), phase.clone())?;
        let (client, connection) = self
            .config
            .connect_raw(stream, tokio_postgres::NoTls)
            .await?;
        let driver = Driver(tokio::spawn(async move {
            let _ = connection.await;
        }));
        let store = Store::new(client);
        // The immutable result and its identity/case binding reach PostgreSQL
        // only through guarded writes under the original enrolled authority.
        phase.store(socket::ANALYST, Ordering::Release);
        let id = match receipt["operation_id"].as_str() {
            Some(id) => {
                store
                    .record_attempt_query_for_identity(issuer, subject, case, id, &query)
                    .await?
            }
            None => {
                store
                    .record_query_for_identity(issuer, subject, case, &query)
                    .await?
            }
        };
        // Stop the transport before dropping the client can queue a termination
        // exchange. Success leaves this same owner available for HTTP delivery.
        drop(driver);
        drop(store);
        Ok(id)
    }
}
/// A confirmed stored execution, still private until guarded delivery. This
/// contains no permission for a later evidence save or another analyst's read.
pub struct Retained {
    id: String,
    completed: Completed,
}
impl Retained {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn result(&self) -> &Completed {
        &self.completed
    }
}
impl Completed {
    /// Consume this execution without accepting replacement rows, provenance,
    /// actor, case or authority. A lost acknowledgement remains an unknown
    /// outcome; this method never retries or obtains another lease.
    /// Cancellation, including before first poll, closes only this request.
    pub fn retain(
        self,
        database: &CaseDatabase,
    ) -> impl Future<Output = Result<Retained>> + Send + '_ {
        let mut attempt = Attempt {
            lease: self.lease.clone(),
            complete: false,
        };
        async move {
            let id = tokio::time::timeout_at(attempt.lease.work_deadline(), database.retain(&self))
                .await??;
            if Instant::now() >= attempt.lease.work_deadline() {
                return Err(lookout_access::Error::Denied.into());
            }
            attempt.complete = true;
            drop(attempt);
            Ok(Retained {
                id,
                completed: self,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retention_endpoint_has_one_explicit_loopback_database() {
        for url in [
            "host=192.0.2.1 user=service dbname=lookout",
            "host=localhost user=service dbname=lookout",
            "host=127.0.0.1,127.0.0.2 user=service dbname=lookout",
            "host=/tmp user=service dbname=lookout",
            "host=127.0.0.1 port=0 user=service dbname=lookout",
            "host=127.0.0.1 user=service",
            "host=127.0.0.1 dbname=lookout",
        ] {
            assert!(
                CaseDatabase::loopback(url.parse().unwrap()).is_err(),
                "accepted {url}"
            );
        }
        for url in [
            "host=127.0.0.1 user=service dbname=lookout",
            "host=::1 port=15432 user=service dbname=lookout",
        ] {
            assert!(CaseDatabase::loopback(url.parse().unwrap()).is_ok());
        }
    }
}
