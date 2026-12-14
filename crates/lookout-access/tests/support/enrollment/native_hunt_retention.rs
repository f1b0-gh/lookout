//! Distinct signed hunts, native expiry and exact physical ownership after restart.
use super::{Cases, Result, Session};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::time::{Duration, Instant, sleep};

struct Hunt {
    body: Value,
    actor: &'static str,
    rows: Vec<usize>,
}

impl Hunt {
    fn new(
        id: &str,
        actor: &'static str,
        reason: &str,
        label: &str,
        predicate: Value,
        rows: Vec<usize>,
    ) -> Self {
        let mut predicate = predicate;
        predicate["scope"] = json!("component");
        predicate["name"] = json!("name");
        Self {
            actor,
            rows,
            body: json!({
                "request_id":id,"hunt_reason":reason,"start_us":1_700_000_000_000_000_i64,
                "end_us":1_700_000_000_000_100_i64,
                "lookups":[{"ioc":label,"definition":"name","predicates":[predicate]}]
            }),
        }
    }

    fn id(&self) -> &str {
        self.body["request_id"].as_str().unwrap()
    }
    fn label(&self) -> &Value {
        &self.body["lookups"][0]["ioc"]
    }
}

fn assert_original(row: &Value, i: usize) {
    let names = match i {
        0 => "rare.example".to_owned(),
        1 => "rare.example, node1.relay.example".to_owned(),
        2 | 3 => format!("node{i}.relay.example"),
        _ => format!("common{i}.example"),
    };
    assert_eq!(row["tenant"], "tenant");
    assert_eq!(row["producer"], "producer");
    assert_eq!(row["status"], "available");
    assert_eq!(row["event_time_us"], 1_700_000_000_000_000_i64 + i as i64);
    assert_eq!(
        row["payload"],
        json!({"host_group":"dmz","owner":"lab","src_ip":"192.0.2.1",
                                      "message":format!("DNS answer {i}: {names}")})
    );
    assert!(row["hot_id"].as_str().unwrap().parse::<i64>().is_ok());
}

fn check_view(view: &Value, active: &[&Hunt], released: &[&Hunt]) {
    let history = view["requests"].as_array().unwrap();
    assert_eq!(history.len(), active.len() + released.len());
    let mut families = BTreeSet::new();
    for (hunts, state) in [(active, "ready"), (released, "released")] {
        for h in hunts {
            let item = history.iter().find(|r| r["request_id"] == h.id()).unwrap();
            assert!(families.insert(item["hunt_id"].as_str().unwrap()));
            assert_eq!(item["actor"]["subject"], h.actor);
            assert_eq!(item["hunt_reason"], h.body["hunt_reason"]);
            assert_eq!(item["status"], state);
            if state == "released" {
                assert_eq!(item["end_actor"], item["actor"]);
                assert!(item["ended_us"].is_i64());
            }
        }
    }
    let rows = view["rows"].as_array().unwrap();
    let expected: BTreeSet<_> = active.iter().flat_map(|h| &h.rows).copied().collect();
    assert_eq!(rows.len(), expected.len());
    let mut ids = BTreeSet::new();
    for i in expected {
        let row = rows
            .iter()
            .find(|r| r["occurrence_id"] == format!("relay-{i}"))
            .unwrap();
        assert_original(row, i);
        assert!(ids.insert(row["hot_id"].as_str().unwrap()));
        let owners = row["provenance"].as_array().unwrap();
        let linked: Vec<_> = active.iter().filter(|h| h.rows.contains(&i)).collect();
        assert_eq!(owners.len(), linked.len());
        for h in linked {
            let link = owners.iter().find(|r| r["request_id"] == h.id()).unwrap();
            assert_eq!(link["iocs"], json!([h.label()]));
        }
    }
}

async fn timed_hunt(cases: &Cases, actor: &Session, hunt: &Hunt) -> Result<(Value, Value)> {
    let start = Instant::now();
    let mut path = "";
    let mut observations = Vec::new();
    let mut first = None;
    loop {
        let empty = json!({});
        let body = if path.is_empty() { &hunt.body } else { &empty };
        let (status, view) = cases.post(Some(actor), true, path, body).await?;
        let elapsed_ms = start.elapsed().as_millis() as u64;
        let route = if path.is_empty() { "create" } else { "view" };
        let mut sample = json!({"route":route,"http":status,"elapsed_ms":elapsed_ms});
        if status == 200 {
            let state = view["requests"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["request_id"] == hunt.id())
                .unwrap()["status"]
                .as_str();
            let rows = view["rows"].as_array().unwrap();
            let mut visible = Vec::new();
            for &i in &hunt.rows {
                if let Some(r) = rows.iter().find(|r| {
                    r["occurrence_id"] == format!("relay-{i}")
                        && r["status"] == "available"
                        && r["provenance"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|p| p["request_id"] == hunt.id())
                }) {
                    assert_original(r, i);
                    visible.push(i);
                }
            }
            sample["status"] = json!(state);
            sample["visible"] = json!(visible.len());
            if first.is_none() && !visible.is_empty() {
                first = Some(
                    json!({"elapsed_ms":elapsed_ms,"route":route,"visible_count":visible.len(),
                                   "observation":observations.len()+1}),
                );
            }
            if state == Some("ready") {
                assert_eq!(visible.len(), hunt.rows.len());
                observations.push(sample);
                let mut timing = json!({"ioc":hunt.label(),"predicate":hunt.body["lookups"][0]["predicates"][0],
                              "request_id":hunt.id(),"ready_ms":elapsed_ms,"first_visible":first.unwrap(),"responses":observations});
                let run = PathBuf::from(std::env::var("LOOKOUT_RUN")?);
                if std::env::var_os("HUNT_TEST_BATCH_ARM").is_some_and(|arm| !arm.is_empty()) {
                    let oracle: Vec<_> = rows
                        .iter()
                        .filter(|row| {
                            row["provenance"].as_array().is_some_and(|owners| {
                                owners.iter().any(|owner| owner["request_id"] == hunt.id())
                            })
                        })
                        .collect();
                    let binding = json!({"url":cases.url, "request":hunt.id(), "oracle":oracle,
                        "label":hunt.label(), "cookie":format!("__Host-lookout_session={}",actor.token().expose())});
                    let root = PathBuf::from(std::env::var("HUNT_TEST_HUNTR")?);
                    let mut reader =
                        tokio::process::Command::new(std::env::var("HUNT_TEST_PYTHON")?)
                            .env_clear()
                            .args(["-I", "-B"])
                            .arg(root.join("benchmarks/signed_rank_timer.py"))
                            .stdin(std::process::Stdio::piped())
                            .stdout(std::process::Stdio::piped())
                            .kill_on_drop(true)
                            .spawn()?;
                    let mut input = reader
                        .stdin
                        .take()
                        .ok_or("missing ranking measurement input")?;
                    let bytes = serde_json::to_vec(&binding)?;
                    let result = tokio::time::timeout(Duration::from_secs(150), async move {
                        input.write_all(&bytes).await?;
                        drop(input);
                        reader.wait_with_output().await
                    })
                    .await??;
                    if !result.status.success() {
                        return Err("signed ranked page measurement failed".into());
                    }
                    timing["ready_to_ranked_ms"] =
                        json!(start.elapsed().as_millis() as u64 - elapsed_ms);
                    timing["ranked_page"] = serde_json::from_slice(&result.stdout)?;
                }
                std::fs::write(
                    run.join(format!("timing-{}.json", hunt.id())),
                    serde_json::to_vec(&timing)?,
                )?;
                return Ok((view, timing));
            }
            assert!(
                matches!(
                    state,
                    Some("searching" | "publishing" | "authorization_wait")
                ),
                "{view}"
            );
            path = if state == Some("authorization_wait") {
                ""
            } else {
                "/view"
            };
        } else if !(status == 503 || status == 409 && view["error"] == "result_changed") {
            return Err(format!("signed {route} returned {status}: {view}").into());
        }
        observations.push(sample);
        if start.elapsed() > Duration::from_secs(360) {
            return Err(format!("signed hunt did not settle: {observations:?}").into());
        }
        sleep(Duration::from_secs(2)).await;
    }
}

async fn physical(phase: &str) -> Result<Value> {
    let script =
        PathBuf::from(std::env::var("HUNT_TEST_HUNTR")?).join("tests/lookout_fixture_worker.py");
    let output = tokio::process::Command::new(std::env::var("HUNT_TEST_PYTHON")?)
        .arg("-B")
        .arg(script)
        .arg(phase)
        .arg("--root")
        .arg(std::env::var("HUNT_TEST_WORKER_RUN")?)
        .arg("--handoff")
        .arg(PathBuf::from(std::env::var("LOOKOUT_RUN")?).join("session.json"))
        .arg("--search")
        .arg(std::env::var("HUNT_TEST_SEARCH")?)
        .arg("--pipelinr")
        .arg(std::env::var("HUNT_TEST_PIPELINR")?)
        .kill_on_drop(true)
        .output()
        .await?;
    if !output.status.success() {
        return Err(format!(
            "physical {phase} check failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

async fn release(cases: &Cases, actor: &Session, hunt: &Hunt) -> Result<Value> {
    let (code, view) = cases
        .authorized(actor, "/release", &json!({"request_id":hunt.id()}))
        .await?;
    assert_eq!(code, 200, "{view}");
    Ok(view)
}

pub(super) async fn exercise(
    cases: &Cases,
    db: &tokio_postgres::Client,
    alice: &Session,
    charlie: &Session,
    request_id: &str,
) -> Result<Value> {
    let ids = db
        .query_one(
            "SELECT gen_random_uuid()::text,gen_random_uuid()::text",
            &[],
        )
        .await?;
    let selective = Hunt::new(
        ids.get(0),
        "charlie",
        "Investigate relay subdomains",
        "selective",
        json!({"op":"wildcard","pattern":"*.relay.example"}),
        vec![1, 2, 3],
    );
    let rare = Hunt::new(
        request_id,
        "alice",
        "Trace rare DNS answers",
        "rare",
        json!({"op":"equal","value":"rare.example"}),
        vec![0, 1],
    );
    let broad = Hunt::new(
        ids.get(1),
        "alice",
        "Survey example domains",
        "broad",
        json!({"op":"wildcard","pattern":"*.example"}),
        (0..16).collect(),
    );
    let seeded = physical("seed").await?;
    let (one, rare_time) = timed_hunt(cases, alice, &rare).await?;
    check_view(&one, &[&rare], &[]);
    let (both, selective_time) = timed_hunt(cases, charlie, &selective).await?;
    check_view(&both, &[&rare, &selective], &[]);
    let expired = physical("expired").await?;
    let (status, after_expiry) = cases.authorized(alice, "/view", &json!({})).await?;
    assert_eq!(status, 200, "{after_expiry}");
    check_view(&after_expiry, &[&rare, &selective], &[]);
    let one_left = release(cases, alice, &rare).await?;
    check_view(&one_left, &[&selective], &[&rare]);
    let partial = physical("partial").await?;
    let run = PathBuf::from(std::env::var("LOOKOUT_RUN")?);
    std::fs::File::create_new(run.join("restart-worker.request"))?;
    let deadline = Instant::now() + Duration::from_secs(90);
    while !run.join("restart-worker.json").is_file() {
        if Instant::now() >= deadline {
            return Err("worker did not restart".into());
        }
        sleep(Duration::from_millis(100)).await;
    }
    let (status, restored) = cases.authorized(charlie, "/view", &json!({})).await?;
    assert_eq!(status, 200, "{restored}");
    check_view(&restored, &[&selective], &[&rare]);
    assert_eq!(restored["rows"], one_left["rows"]);
    let closed = release(cases, charlie, &selective).await?;
    check_view(&closed, &[], &[&rare, &selective]);
    let last = physical("last").await?;
    let (sweep, broad_time) = timed_hunt(cases, alice, &broad).await?;
    check_view(&sweep, &[&broad], &[&rare, &selective]);
    let final_view = release(cases, alice, &broad).await?;
    check_view(&final_view, &[], &[&rare, &selective, &broad]);
    Ok(
        json!({"signed_responses":{"after_expiry":after_expiry,"after_first_release_and_restart":restored,"after_last_release":closed},
       "first_visible":[rare_time,selective_time,broad_time],"physical":[seeded,expired,partial,last]}),
    )
}
