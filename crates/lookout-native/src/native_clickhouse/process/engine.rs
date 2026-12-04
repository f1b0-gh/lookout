//! Bounded Docker Engine metadata over the operator-selected local Unix socket.
use super::{Error, Inspection, Network, ProcessEngine, Topology, configuration, select};
use reqwest::{Client, redirect::Policy};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeMap, path::Path};
use tokio::time::Instant;

#[derive(Clone)]
pub(super) struct Engine(Client);

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Container {
    id: String,
    image: String,
    config: Config,
    state: State,
    network_settings: Networks,
}
/// The same four Docker fields selected by the CLI inspection template.
/// Keep their complete JSON values for the existing canonical configuration digest.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct ServiceFields {
    config: Value,
    path: Value,
    args: Value,
    mounts: Value,
}
#[derive(Deserialize)]
struct Config {
    #[serde(rename = "Hostname")]
    hostname: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct State {
    started_at: String,
    pid: u32,
    running: bool,
    paused: bool,
    restarting: bool,
}
#[derive(Deserialize)]
struct Networks {
    #[serde(rename = "Networks")]
    networks: BTreeMap<String, Network>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Processes {
    titles: Vec<String>,
    processes: Vec<[String; 3]>,
}

impl Engine {
    pub(super) fn new(socket: &Path) -> Result<Self, Error> {
        Ok(Self(
            Client::builder()
                .unix_socket(socket.to_owned())
                .no_proxy()
                .redirect(Policy::none())
                // The participant runtime sleeps between observations. Each request
                // needs a connection driver on its currently executing runtime.
                .pool_max_idle_per_host(0)
                .http1_only()
                .build()
                .map_err(|_| "Local Docker metadata transport unavailable")?,
        ))
    }

    async fn get(&self, container: &str, route: &str, deadline: Instant) -> Result<Vec<u8>, Error> {
        // The caller validated a single container name before starting capture.
        let endpoint = format!("http://localhost/v1.44/containers/{container}/{route}");
        tokio::time::timeout_at(deadline, async {
            let mut response = self.0.get(endpoint).send().await.map_err(|_| ())?;
            if response.status() != reqwest::StatusCode::OK {
                return Err(());
            }
            let mut bytes = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
                if bytes.len() + chunk.len() > 262_144 {
                    return Err(());
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(bytes)
        })
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| "Local Docker metadata unavailable or exceeded its deadline".into())
    }

    pub(super) async fn inspect(
        &self,
        name: &str,
        service: Option<(ProcessEngine, &Path)>,
        deadline: Instant,
    ) -> Result<(Inspection, Option<configuration::ServiceConfiguration>), Error> {
        let bytes = self.get(name, "json", deadline).await?;
        let c: Container = serde_json::from_slice(&bytes)
            .map_err(|_| "Local Docker identity metadata is invalid")?;
        let observed = Inspection {
            id: c.id,
            image: c.image,
            hostname: c.config.hostname,
            started_at: c.state.started_at,
            pid: c.state.pid,
            running: c.state.running,
            paused: c.state.paused,
            restarting: c.state.restarting,
            networks: c.network_settings.networks,
        };
        observed.validate()?;
        let configuration = match service {
            Some((engine, root)) => {
                // Decode both projections from one daemon snapshot. Re-read the
                // mounted files here on each side of the process topology checks.
                let fields: ServiceFields = serde_json::from_slice(&bytes)
                    .map_err(|_| "Service metadata encoding is invalid")?;
                Some(configuration::inspect(
                    serde_json::to_value(fields)?,
                    engine,
                    root,
                )?)
            }
            None => None,
        };
        Ok((observed, configuration))
    }

    pub(super) async fn topology(
        &self,
        name: &str,
        engine: ProcessEngine,
        deadline: Instant,
    ) -> Result<Topology, Error> {
        let bytes = self
            .get(name, "top?ps_args=-eo%20pid%2Cppid%2Ccomm", deadline)
            .await?;
        let table: Processes = serde_json::from_slice(&bytes)
            .map_err(|_| "Local Docker process topology metadata is invalid")?;
        if table.titles != ["PID", "PPID", "COMMAND"] {
            return Err("Unexpected Docker process table columns".into());
        }
        let mut rows = String::from("PID PPID COMMAND\n");
        for fields in table.processes {
            if fields
                .iter()
                .any(|v| v.is_empty() || v.chars().any(char::is_whitespace))
            {
                return Err("Invalid Docker process table field".into());
            }
            rows.push_str(&fields.join(" "));
            rows.push('\n');
        }
        select(&rows, engine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_preserves_exact_cli_fields_and_refuses_incomplete_inspection() {
        let cli = serde_json::json!({"Config":{"Env":["K=V"],"Cmd":null},"Args":[],
            "Path":"java","Mounts":[{"Type":"bind","RW":false,"Driver":""}]});
        let mut engine = cli.clone();
        engine["State"] = serde_json::json!({"Running":true});
        let fields: ServiceFields = serde_json::from_value(engine.clone()).unwrap();
        assert_eq!(serde_json::to_value(fields).unwrap(), cli);
        for key in ["Config", "Path", "Args", "Mounts"] {
            let mut missing = engine.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(serde_json::from_value::<ServiceFields>(missing).is_err());
        }
    }

    #[test]
    #[ignore = "uses the host's explicitly selected local Docker socket"]
    fn metadata_moves_between_idle_participant_and_request_runtimes() {
        let path = std::fs::canonicalize("/run/docker.sock").unwrap();
        let api = Engine::new(&path).unwrap();
        let runtime = || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let participant = runtime();
        let request = runtime();
        let ping = || async {
            let reply = api.0.get("http://localhost/_ping").send().await.unwrap();
            assert_eq!(reply.status(), reqwest::StatusCode::OK);
            assert_eq!(reply.bytes().await.unwrap().as_ref(), b"OK");
        };
        participant.block_on(ping());
        // The original participant is waiting on its synchronous owner queue.
        // A request cannot use an idle connection whose task runs only there.
        request.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(2), ping())
                .await
                .unwrap();
        });
    }
}
