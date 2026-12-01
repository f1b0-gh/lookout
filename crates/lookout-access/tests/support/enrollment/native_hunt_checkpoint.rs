use super::{Cases, Result, Session};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PREPARED: &str = "x-lookout-hunt-checkpoint-prepared";
const MEMBER: &str = "x-lookout-hunt-checkpoint";
const CURRENT: &str = "x-lookout-hunt-current-checkpoint";

pub(super) async fn exercise(
    cases: &Cases,
    alice: &Session,
    bob: &Session,
    request_id: &str,
    ready: &Value,
) -> Result<Value> {
    let request = &ready["requests"][0];
    assert_eq!(request["request_id"], request_id);
    assert_eq!(request["available_count"], 501);
    assert_eq!(request["matched_count"], 501);
    let member = Cases {
        source_request: Some(request_id.to_owned()),
        checkpoint: Some("v1"),
        ..cases.clone()
    };
    let first = json!({"page_size":1});
    let response = member.response(Some(alice), true, "/view", &first).await?;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response
            .headers()
            .get(PREPARED)
            .and_then(|v| v.to_str().ok()),
        Some("v1")
    );
    assert!(response.headers().get(MEMBER).is_none());
    let original = response.bytes().await?;
    let capture = Cases {
        checkpoint: Some("capture-v1"),
        ..member.clone()
    };
    let response = capture.response(Some(alice), true, "/view", &first).await?;
    assert_eq!(response.status(), 200);
    let stamp = response
        .headers()
        .get(MEMBER)
        .ok_or("missing capture proof")?
        .to_owned();
    assert_eq!(stamp.as_bytes().len(), 64);
    assert!(response.headers().get(CURRENT).is_none());
    assert_eq!(response.bytes().await?, original);
    let page: Value = serde_json::from_slice(&original)?;
    let mut ids = std::collections::BTreeSet::new();
    let mut current_page = page.clone();
    let mut pages = 0;
    loop {
        pages += 1;
        let rows = current_page["rows"]
            .as_array()
            .ok_or("missing governed rows")?;
        assert!(!rows.is_empty());
        for row in rows {
            let id = row["occurrence_id"]
                .as_str()
                .ok_or("missing occurrence ID")?;
            assert!(ids.insert(id.to_owned()));
        }
        assert!(ids.len() <= 501);
        let Some(cursor) = current_page["next_cursor"].as_str() else {
            break;
        };
        let continuation = json!({"page_size":500, "cursor":cursor});
        let response = member
            .response(Some(alice), true, "/view", &continuation)
            .await?;
        assert_eq!(response.status(), 200);
        assert_eq!(response.headers().get(MEMBER), Some(&stamp));
        current_page = serde_json::from_slice(&response.bytes().await?)?;
    }
    let expected = (0..501).map(|i| format!("relay-{i}")).collect();
    assert_eq!(ids, expected);
    let mut current = Cases {
        replay: Some(format!("{:x};0", Sha256::digest(&original))),
        checkpoint: Some("current-v1"),
        ..member
    };
    let response = current.response(Some(alice), true, "/view", &first).await?;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers().get(CURRENT), Some(&stamp));
    assert!(response.headers().get(MEMBER).is_none());
    let compact: Value = serde_json::from_slice(&response.bytes().await?)?;
    assert_eq!(compact["rank_replay"], "v1");
    assert_eq!(compact["rows"], page["rows"]);
    let denied = current.response(Some(bob), true, "/view", &first).await?;
    assert_eq!(denied.status(), 403);
    assert!(denied.headers().get(CURRENT).is_none());
    let destination = std::env::var("LOOKOUT_HUNT_RANK_DESTINATION_IP").as_deref() == Ok("1");
    if destination {
        // relay-0 is a non-winner with an explicitly enrolled, known address.
        assert_ne!(page["rows"][0]["occurrence_id"], "relay-0");
        let container = std::env::var("ANTALYA_TEST_CONTAINER")?;
        let command = crate::enrollment::native_participant::command;
        let predicate = " WHERE message='relay.example event 0'";
        let original = command(
            &container,
            &format!("SELECT groupArray(dst_ip) FROM logs.events_ice_v{predicate}"),
        )
        .await?;
        assert_eq!(original, "['203.0.113.8']");
        let update = |value: &str| {
            format!(
                "ALTER TABLE logs.events_ice_v UPDATE dst_ip='{value}'{predicate} SETTINGS mutations_sync=2"
            )
        };
        command(&container, &update("203.0.113.99")).await?;
        let stale = current.response(Some(alice), true, "/view", &first).await;
        command(&container, &update("203.0.113.8")).await?;
        let stale = stale?;
        assert_eq!(stale.status(), 200);
        assert!(stale.headers().get(CURRENT).is_none());
    }
    let (status, released) = cases
        .authorized(alice, "/release", &json!({"request_id":request_id}))
        .await?;
    assert_eq!(status, 200);
    assert_eq!(released["rows"], json!([]));
    current.replay = None;
    let response = current.response(Some(alice), true, "/view", &first).await?;
    assert_eq!(response.status(), 200);
    assert!(response.headers().get(CURRENT).is_none());
    let empty: Value = serde_json::from_slice(&response.bytes().await?)?;
    assert_eq!(empty["rows"], json!([]));
    Ok(json!({
        "matches":501,"verified_scoped_originals":ids.len(),"scoped_pages_checked":pages,"current_proof_matched":true,
        "destination_ip_loser_invalidated":destination,"compact_winner_verified":true,"narrow_grant_status":403,"proof_withheld_after_release":true
    }))
}
