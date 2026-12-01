//! Exercise the real supervised analyst CLI while the signed case is still live.
use super::{Cases, Result, Session};
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;

enum Readiness {
    Ready,
    Refused(Value),
}

async fn ready(
    cases: &Cases,
    actor: &Session,
    submit: &Value,
    request: &str,
    count: usize,
) -> Result<Readiness> {
    let run = PathBuf::from(std::env::var("LOOKOUT_RUN")?);
    let start = tokio::time::Instant::now();
    let mut first = None;
    let mut create = true;
    let mut admitted = false;
    // The enrolled worker ends a pending request after 600 seconds. Large
    // hunts observe that terminal state with a short allowance for polling.
    let observer_ms = if count > 501 { 630_000 } else { 360_000 };
    loop {
        let (mut http, mut view) = if create {
            cases.authorized(actor, "", submit).await?
        } else {
            cases.authorized(actor, "/view", &json!({})).await?
        };
        if admitted && create && http == 409 {
            (http, view) = cases.authorized(actor, "/view", &json!({})).await?;
            create = false;
        }
        let elapsed = start.elapsed().as_millis() as u64;
        if http != 200 {
            if !matches!(http, 401 | 403 | 409 | 413 | 429 | 503) {
                return Err(format!("unexpected HTTP {http} from scale admission").into());
            }
            let disposition = json!({"kind":"http","route":if create {"submit"} else {"view"},"status":http,"elapsed_ms":elapsed});
            std::fs::write(
                run.join("submission.json"),
                serde_json::to_vec(&disposition)?,
            )?;
            return Ok(Readiness::Refused(disposition));
        }
        let history = view["requests"]
            .as_array()
            .ok_or("missing signed history")?;
        let saved = history
            .iter()
            .find(|r| r["request_id"] == request)
            .ok_or("missing submitted request")?;
        admitted = true;
        let state = saved["status"].as_str().ok_or("missing signed status")?;
        if first.is_none()
            && view["rows"]
                .as_array()
                .ok_or("missing signed rows")?
                .iter()
                .any(|r| {
                    r["status"] == "available"
                        && r["provenance"]
                            .as_array()
                            .is_some_and(|links| links.iter().any(|o| o["request_id"] == request))
                })
        {
            first = Some(elapsed);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_micros() as u64;
        let timing = json!({"status":state,"elapsed_ms":elapsed,"problem":saved["problem"],"gaps":saved["gaps"],
            "diagnostics":saved["diagnostics"],"ended_us":saved["ended_us"],
            "matched":saved["matched_count"],"available":saved["available_count"],"submission_to_first_original_ms":first,
            "ready_at_us":(state=="ready").then_some(now),"submission_to_ready_ms":(state=="ready").then_some(elapsed)});
        std::fs::write(run.join("submission.json"), serde_json::to_vec(&timing)?)?;
        match state {
            "ready" => {
                if saved["matched_count"] != count || saved["available_count"] != count {
                    return Err("signed readiness count differs from corpus".into());
                }
                return Ok(Readiness::Ready);
            }
            "searching" | "publishing" | "authorization_wait" => {
                if elapsed >= observer_ms {
                    return Ok(Readiness::Refused(
                        json!({"kind":"fixture_poll_deadline","timing":timing}),
                    ));
                }
                create = state == "authorization_wait";
            }
            "incomplete" | "expired" | "released" => {
                return Ok(Readiness::Refused(
                    json!({"kind":"worker_terminal","timing":timing}),
                ));
            }
            _ => return Err("unrecognized signed readiness state".into()),
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
}

fn arm_ok(value: &Value) -> bool {
    value["first_encoded_original"]["verified_us"].is_u64()
        && value["continuation_validation"]["offset"] == 20
        && value["continuation_validation"]["oracle_rows"] == 10
        && ["cold_first", "warm_first", "warm_next"]
            .iter()
            .all(|phase| {
                value[*phase]["oracle_rows"] == 10
                    && value[*phase]["next_cursor_checked"] == true
                    && value[*phase]["http"]
                        .as_array()
                        .is_some_and(|r| !r.is_empty())
            })
}
fn refusal_ok(value: &Value) -> bool {
    let refusal = &value["refusal"];
    if !matches!(
        refusal["phase"].as_str(),
        Some(
            "cold_first"
                | "warm_first"
                | "warm_next"
                | "first_encoded_original"
                | "cursor_validation"
        )
    ) {
        return false;
    }
    match refusal["kind"].as_str() {
        Some("http") => {
            let code = refusal["status"].as_u64();
            let observations = refusal
                .get("reads")
                .or_else(|| refusal.get("http"))
                .and_then(Value::as_array);
            matches!(code, Some(401 | 403 | 409 | 413 | 429 | 503))
                && observations
                    .is_some_and(|rows| rows.iter().any(|r| r["status"].as_u64() == code))
        }
        Some("socket_timeout") => refusal
            .get("reads")
            .or_else(|| refusal.get("http"))
            .and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().any(|r| r["transport_failure"] == "timeout")),
        Some("expired" | "read_deadline" | "encoded_limit" | "decoded_limit") => true,
        _ => false,
    }
}
fn classify(code: Option<i32>, stdout: &[u8], setting: &str) -> Result<Value> {
    let report: Value = serde_json::from_slice(stdout)?;
    let arms = match setting {
        "paired-identity-first" | "paired-gzip-first" => {
            let order = if setting == "paired-gzip-first" {
                json!(["gzip", "identity"])
            } else {
                json!(["identity", "gzip"])
            };
            if report["encoding_order"] != order
                || report["arms"].as_object().is_none_or(|a| a.len() != 2)
            {
                return Err("malformed paired signed measurement".into());
            }
            vec![&report["arms"]["gzip"], &report["arms"]["identity"]]
        }
        "identity" | "gzip" => vec![&report],
        _ => return Err("unknown signed encoding".into()),
    };
    match code {
        Some(0) if report.get("refusal").is_none() && arms.iter().all(|r| arm_ok(r)) => {
            Ok(json!({"ranked":report,"reader_exit":0}))
        }
        Some(3)
            if report["refusal"].is_object()
                && arms.iter().any(|r| refusal_ok(r))
                && arms.iter().all(|r| arm_ok(r) || refusal_ok(r)) =>
        {
            Ok(json!({"ranked":null,"reader_exit":3,"measurement_refusal":report}))
        }
        _ => Err("signed ranking oracle, reader process or receipt failed verification".into()),
    }
}

async fn ranked(
    cases: &Cases,
    actor: &Session,
    denied_actor: &Session,
    request: &str,
    count: usize,
) -> Result<Value> {
    let scope = Cases {
        source_request: Some(request.to_owned()),
        checkpoint: Some("current-v1"),
        ..cases.clone()
    };
    let deny = scope
        .response(Some(denied_actor), true, "/view", &json!({"page_size":1}))
        .await?;
    if deny.status() != 403
        || deny
            .headers()
            .contains_key("x-lookout-hunt-current-checkpoint")
    {
        return Err("narrow signed grant accepted or attested the read".into());
    }
    let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
    let count_output = tokio::process::Command::new("docker")
        .args([
            "exec",
            &container,
            "clickhouse-client",
            "--query",
            "SELECT count() FROM logs.events_ice_v",
        ])
        .output()
        .await?;
    if !count_output.status.success() {
        return Err("could not count the physical signed fixture".into());
    }
    let table_rows: usize = std::str::from_utf8(&count_output.stdout)?.trim().parse()?;
    if table_rows < count {
        return Err("physical count below signed count".into());
    }
    let root = PathBuf::from(std::env::var("HUNT_TEST_HUNTR")?);
    let scratch = PathBuf::from(std::env::var("LOOKOUT_RUN")?).join("tmp");
    let binding = json!({
        "url":cases.url, "request":request, "scratch":scratch, "matches":count,"physical_rows":table_rows,
        "encoding":std::env::var("HUNT_SCALE_ENCODING")?,
        "padding":std::env::var("HUNT_SCALE_PADDING")?.parse::<usize>()?,
        "cookie":format!("__Host-lookout_session={}",actor.token().expose())
    });
    let mut child = tokio::process::Command::new(std::env::var("HUNT_TEST_PYTHON")?)
        .env_clear()
        .args(["-I", "-B"])
        .arg(root.join("benchmarks/signed_scale.py"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut input = child
        .stdin
        .take()
        .ok_or("missing signed scale benchmark input")?;
    input.write_all(&serde_json::to_vec(&binding)?).await?;
    drop(input);
    let result = child.wait_with_output().await?;
    let mut report = classify(
        result.status.code(),
        &result.stdout,
        &std::env::var("HUNT_SCALE_ENCODING")?,
    )?;
    report["physical_rows"] = json!(table_rows);
    report["narrow_grant_status"] = json!(403);
    // Keep verified reader measurements even if a later signed lifecycle step
    // refuses. Only the final HTTP and independent purge receipts attest release.
    std::fs::write(
        PathBuf::from(std::env::var("LOOKOUT_RUN")?).join("rank-reader-receipt.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    Ok(report)
}

pub(super) async fn exercise(
    cases: &Cases,
    actor: &Session,
    denied_actor: &Session,
    auth: &lookout_auth::BrowserAuth,
    clock: &crate::Clock,
    submit: &Value,
) -> Result<Value> {
    let request = submit["request_id"]
        .as_str()
        .ok_or("missing submitted request ID")?;
    let count = std::env::var("HUNT_SCALE_ROWS")?.parse::<usize>()?;
    let readiness = ready(cases, actor, submit, request, count).await;
    let was_ready = matches!(&readiness, Ok(Readiness::Ready));
    let measured = match readiness {
        Ok(Readiness::Ready) => {
            async {
                let mut receipt = ranked(cases, actor, denied_actor, request, count).await?;
                if count == 501
                    && std::env::var("HUNT_SCALE_ENCODING").as_deref() == Ok("gzip")
                    && receipt["ranked"].is_object()
                {
                    receipt["gzip_delivery"] =
                        super::gzip_delivery_checks(cases, auth, clock, request).await?;
                }
                Ok(receipt)
            }
            .await
        }
        Ok(Readiness::Refused(reason)) => {
            Ok(json!({"readiness_refused":true,"disposition":reason,"ranked":null}))
        }
        Err(error) => Err(error),
    };
    let cleanup = crate::signin(auth, clock, &actor.identity().principal().subject).await?;
    let (status, released) = cases
        .authorized(&cleanup, "/release", &json!({"request_id":request}))
        .await?;
    let scope = Cases {
        source_request: Some(request.to_owned()),
        checkpoint: Some("current-v1"),
        ..cases.clone()
    };
    if status == 200 {
        let after = scope
            .response(Some(&cleanup), true, "/view", &json!({"page_size":1}))
            .await?;
        if released["rows"] != json!([])
            || after.status() != 200
            || after
                .headers()
                .contains_key("x-lookout-hunt-current-checkpoint")
            || serde_json::from_slice::<Value>(&after.bytes().await?)?["rows"] != json!([])
        {
            return Err("post-release signed read exposed an original or proof".into());
        }
    } else if was_ready || status != 404 {
        return Err(format!("signed scale cleanup returned HTTP {status}").into());
    }
    let mut receipt = match measured {
        Ok(value) => value,
        Err(error) => {
            let record = json!({"matches":count,"benchmark_error":true,"readiness_refused":!was_ready,
                              "release_http_status":status,"proof_withheld_after_release":status==200});
            std::fs::write(
                PathBuf::from(std::env::var("LOOKOUT_RUN")?).join("hunt-http-receipt.json"),
                serde_json::to_vec(&record)?,
            )?;
            return Err(error);
        }
    };
    receipt["matches"] = json!(count);
    receipt["release_http_status"] = json!(status);
    receipt["proof_withheld_after_release"] = json!(status == 200);
    Ok(receipt)
}

#[test]
fn signed_scale_reader_errors_are_not_refusals() {
    assert!(classify(Some(1), br#"{"error":"wrong winner"}"#, "identity").is_err());
    assert!(classify(Some(0), b"{}", "identity").is_err());
    assert!(classify(Some(3), b"bad output", "identity").is_err());
    assert!(classify(None, br#"{"refusal":{"kind":"http"}}"#, "identity").is_err());
}
