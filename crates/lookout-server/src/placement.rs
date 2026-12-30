//! Private, immutable placement for GNAP replay, control and protected policy.
use crate::Result;
use lo_gnap_db::LedgerSettings;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    root: PathBuf,
    endpoint: LedgerSettings,
}

struct Table(Vec<Route>);
impl Table {
    fn decode(bytes: &[u8]) -> Result<Self> {
        let routes: Vec<Route> = serde_json::from_slice(bytes)?;
        if routes.is_empty() || routes.len() > 32 {
            return Err("Expected one to 32 Lookout ledger routes".into());
        }
        for (i, route) in routes.iter().enumerate() {
            let endpoint = &route.endpoint;
            if !lo_host_input::clean(&route.root)
                || route.root.parent().is_none()
                || !lo_host_input::clean(&endpoint.credentials)
                || endpoint.credentials.parent().is_none()
                || endpoint.stream == 0
                || endpoint.brokers.iter().enumerate().any(|(j, addr)| {
                    addr.port() == 0
                        || addr.ip().is_unspecified()
                        || endpoint.brokers[..j].contains(addr)
                })
                || routes[..i].iter().any(|other| {
                    route.root.starts_with(&other.root)
                        || other.root.starts_with(&route.root)
                        || endpoint.stream == other.endpoint.stream
                })
            {
                return Err("Invalid or overlapping Lookout ledger route".into());
            }
        }
        Ok(Self(routes))
    }

    fn select(&self, root: &Path) -> Result<LedgerSettings> {
        self.0
            .iter()
            .find(|r| r.root == root)
            .map(|r| r.endpoint.clone())
            .ok_or_else(|| "No Lookout ledger route for this custody root".into())
    }
}

pub(crate) fn endpoint(root: &Path) -> Result<LedgerSettings> {
    static TABLE: OnceLock<Table> = OnceLock::new();
    if TABLE.get().is_none() {
        let path = std::env::var_os("LOOKOUT_LEDGER_CONFIG")
            .ok_or("LOOKOUT_LEDGER_CONFIG must name the private ledger route file")?;
        let bytes = lo_host_input::bytes(Path::new(&path), 64 * 1024, true)?;
        // Even simultaneous callers select from the same winning table.
        let _ = TABLE.set(Table::decode(&bytes)?);
    }
    TABLE
        .get()
        .ok_or("Missing Lookout ledger route table")?
        .select(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn route(root: &str, stream: u64) -> Value {
        json!({"root":root,"endpoint":{"stream":stream,"credentials":"/etc/lo/credentials",
            "brokers":["127.0.0.1:101","127.0.0.1:102","127.0.0.1:103"]}})
    }

    fn table(records: &[Value]) -> Result<Table> {
        Table::decode(&serde_json::to_vec(records)?)
    }

    #[test]
    fn rejects_invalid_and_aliased_routes_before_selecting_any_writer() {
        let a = route("/private/application", 1);
        let b = route("/private/business", 2);
        let c = route("/private/control", 3);
        let t = table(&[a.clone(), b.clone(), c]).unwrap();
        assert_eq!(t.select(Path::new("/private/business")).unwrap().stream, 2);
        assert!(t.select(Path::new("/private/missing")).is_err());
        for bad in [
            route("relative", 3),
            route("/private/../control", 3),
            route("/private/application/child", 3),
            route("/private", 3),
            route("/private/application", 2),
            route("/private/control", 1),
            route("/private/control", 0),
        ] {
            assert!(table(&[a.clone(), bad]).is_err());
        }
        for (field, bad) in [
            ("credentials", json!("relative")),
            (
                "brokers",
                json!(["127.0.0.1:1", "127.0.0.1:1", "127.0.0.1:2"]),
            ),
            (
                "brokers",
                json!(["127.0.0.1:0", "127.0.0.1:1", "127.0.0.1:2"]),
            ),
            (
                "brokers",
                json!(["0.0.0.0:1", "127.0.0.1:1", "127.0.0.1:2"]),
            ),
            ("provision", json!(true)),
        ] {
            let mut other = b.clone();
            other["endpoint"][field] = bad;
            assert!(table(&[a.clone(), other]).is_err());
        }
        assert!(table(&[]).is_err());
        assert!(
            table(
                &(1..=33)
                    .map(|id| route(&format!("/role/{id}"), id))
                    .collect::<Vec<_>>()
            )
            .is_err()
        );
    }

    #[test]
    #[ignore = "set LOOKOUT_PLACEMENT_TRACES to the generated Quint ITF directory"]
    fn replay_placement() {
        let dir = PathBuf::from(std::env::var_os("LOOKOUT_PLACEMENT_TRACES").unwrap());
        let root = Path::new("/private/grants");
        let mut seen = std::collections::BTreeSet::new();
        for n in 0..40 {
            let bytes = std::fs::read(dir.join(format!("trace-{n}.itf.json"))).unwrap();
            let trace: Value = serde_json::from_slice(&bytes).unwrap();
            let mut entries = vec![route("/private/grants", 1), route("/private/business", 2)];
            for row in trace["states"].as_array().unwrap() {
                let event = row["event"].as_str().unwrap();
                seen.insert(event.to_owned());
                match event {
                    "alias" => entries.push(route("/private/same", 1)),
                    "missing" => entries.retain(|entry| entry["root"] != "/private/grants"),
                    "invalid" => entries.push(route("/private/invalid", 0)),
                    _ => {}
                }
                let selected = table(&entries).and_then(|t| t.select(root));
                assert_eq!(selected.is_ok(), row["s"]["valid"], "trace {n} {event}");
                if row["s"]["active"] == true {
                    assert_eq!(selected.unwrap().stream, 1);
                    assert_eq!(row["s"]["live"], true);
                }
            }
        }
        assert_eq!(seen.len(), 11);
    }
}
