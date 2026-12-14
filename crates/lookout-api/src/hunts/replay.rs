use super::{Reply, error, unavailable};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

pub(super) struct RankReplay<'a> {
    source_request: &'a str,
    sha256: &'a str,
    positions: Vec<usize>,
}

impl<'a> RankReplay<'a> {
    pub(super) fn parse(source_request: &'a str, value: &'a str) -> Result<Self, Reply> {
        let invalid = || error(400, "invalid_request");
        const MAX_POSITIONS: usize = 100;
        // A position takes at most three digits plus one separator.
        if value.len() > 64 + 4 * MAX_POSITIONS {
            return Err(invalid());
        }
        let (sha256, list) = value
            .split_once(';')
            .map_or((value, None), |(sha, list)| (sha, Some(list)));
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        let mut positions = Vec::new();
        if let Some(list) = list {
            for item in list.split(',') {
                if item.len() > 3
                    || !item.bytes().all(|b| b.is_ascii_digit())
                    || (item.len() > 1 && item.starts_with('0'))
                {
                    return Err(invalid());
                }
                let index = item.parse::<usize>().map_err(|_| invalid())?;
                if positions.len() == MAX_POSITIONS
                    || index >= 500
                    || positions.last().is_some_and(|last| *last >= index)
                {
                    return Err(invalid());
                }
                positions.push(index);
            }
        }
        Ok(Self {
            source_request,
            sha256,
            positions,
        })
    }

    // Only the ordinary, fully projected public page enters this function.
    pub(super) fn response(&self, body: &[u8]) -> Result<Vec<u8>, Reply> {
        #[derive(Deserialize, Serialize)]
        struct Page<'a> {
            source_request_id: &'a str,
            requests: &'a RawValue,
            valid_until_us: &'a RawValue,
            next_cursor: &'a RawValue,
            #[serde(borrow)]
            rows: Vec<&'a RawValue>,
        }
        #[derive(Serialize)]
        struct Compact<'a> {
            rank_replay: &'static str,
            sha256: &'a str,
            row_count: usize,
            positions: &'a [usize],
            #[serde(flatten)]
            page: Page<'a>,
        }

        // RawValue borrows already-authorized JSON, including exact numeric payloads.
        let mut page: Page = serde_json::from_slice(body).map_err(|_| unavailable(false))?;
        if page.source_request_id != self.source_request {
            return Err(unavailable(false));
        }
        let digest = format!("{:x}", Sha256::digest(body));
        if digest != self.sha256 {
            return Err(error(409, "result_changed"));
        }
        let row_count = page.rows.len();
        page.rows = self
            .positions
            .iter()
            .map(|&index| {
                page.rows
                    .get(index)
                    .copied()
                    .ok_or_else(|| error(400, "invalid_request"))
            })
            .collect::<Result<_, _>>()?;
        serde_json::to_vec(&Compact {
            rank_replay: "v1",
            sha256: &digest,
            row_count,
            positions: &self.positions,
            page,
        })
        .map_err(|_| unavailable(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};

    const SOURCE: &str = "00000000-0000-4000-8000-000000000001";
    fn full_page() -> Value {
        json!({
            "source_request_id":SOURCE,"requests":[{"request_id":SOURCE,"status":"ready"}],
            "linked_requests":[],"valid_until_us":1931234567890123_i64,"next_cursor":"cursor","has_more":true,
            "next_history_cursor":null, "rows":[{"payload":"losing original"},{"payload":"winning original", "hot_id":"9223372036854775807"}]
        })
    }

    #[test]
    fn replay_returns_only_winners_and_page_continuation() {
        let page = full_page();
        let body = page.to_string().into_bytes();
        let digest = format!("{:x}", Sha256::digest(&body));
        for (suffix, positions, rows) in [
            (";1", json!([1]), json!([page["rows"][1]])),
            (";0,1", json!([0, 1]), page["rows"].clone()),
            ("", json!([]), json!([])),
        ] {
            let header = format!("{digest}{suffix}");
            let replay = RankReplay::parse(SOURCE, &header).ok().unwrap();
            let response = replay.response(&body).ok().unwrap();
            let response: Value = serde_json::from_slice(&response).unwrap();
            assert_eq!(
                response,
                json!({
                    "rank_replay":"v1","sha256":digest,"source_request_id":SOURCE,"requests":page["requests"],
                    "valid_until_us":page["valid_until_us"],"next_cursor":"cursor","row_count":2,"positions":positions,"rows":rows
                })
            );
        }
    }

    #[test]
    fn replay_returns_empty_terminal_pages_with_the_original_deadline() {
        let mut page = full_page();
        page["rows"] = json!([]);
        page["next_cursor"] = Value::Null;
        page["has_more"] = json!(false);
        page["valid_until_us"] = Value::Null;
        page["requests"][0]["status"] = json!("released");
        let body = page.to_string().into_bytes();
        let digest = format!("{:x}", Sha256::digest(&body));
        let replay = RankReplay::parse(SOURCE, &digest).ok().unwrap();
        let response: Value =
            serde_json::from_slice(&replay.response(&body).ok().unwrap()).unwrap();
        assert_eq!(response["row_count"], 0);
        assert_eq!(response["rows"], json!([]));
        assert_eq!(response["positions"], json!([]));
        assert_eq!(response.get("next_cursor"), Some(&Value::Null));
        assert_eq!(response.get("valid_until_us"), Some(&Value::Null));
    }

    #[test]
    fn replay_rejects_changed_losers_or_wire_bytes_and_positions_past_the_page() {
        let mut page = full_page();
        let body = page.to_string().into_bytes();
        let digest = format!("{:x}", Sha256::digest(&body));
        let header = format!("{digest};1");
        let replay = RankReplay::parse(SOURCE, &header).ok().unwrap();
        page["rows"][0]["payload"] = json!("changed loser");
        for changed in [
            page.to_string().into_bytes(),
            [body.clone(), vec![b' ']].concat(),
        ] {
            let err = replay.response(&changed).err().unwrap();
            assert_eq!(err.status.as_u16(), 409);
            assert_eq!(
                serde_json::from_slice::<Value>(&err.body).unwrap(),
                json!({"error":"result_changed"})
            );
        }
        let header = format!("{digest};2");
        let replay = RankReplay::parse(SOURCE, &header).ok().unwrap();
        assert_eq!(replay.response(&body).err().unwrap().status.as_u16(), 400);
    }

    #[test]
    fn replay_requires_the_worker_to_apply_the_exact_scope() {
        let mut page = full_page();
        for marker in [None, Some("00000000-0000-4000-8000-000000000002")] {
            page.as_object_mut().unwrap().remove("source_request_id");
            if let Some(marker) = marker {
                page["source_request_id"] = json!(marker);
            }
            let body = page.to_string().into_bytes();
            let digest = format!("{:x}", Sha256::digest(&body));
            let replay = RankReplay::parse(SOURCE, &digest).ok().unwrap();
            assert_eq!(replay.response(&body).err().unwrap().status.as_u16(), 503);
        }
    }
}
