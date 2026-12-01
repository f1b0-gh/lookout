//! A single logical MergeTree scan binds each page's visible values to the
//! full ranked collection. Only IDs and fixed-size digests cross the FDW.
use super::Observation;
use lo_control::cas::Error;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::Read;
use tokio_postgres::{Transaction, types::Type};

const MAX_ROWS: usize = 1_000_000;
const CHUNK_ROWS: usize = 8;
const CHUNKS_PER_GROUP: usize = 1024;
const BASE: [&str; 4] = ["host_group", "owner", "src_ip", "message"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct RankShape {
    hosts: bool,
    destination_ip: bool,
}

/// Return whether the qualified rank projection contains both host columns.
pub fn rank_shape(fields: &[String]) -> Option<bool> {
    projection(fields).map(|shape| shape.hosts)
}

pub(super) fn projection(fields: &[String]) -> Option<RankShape> {
    let has = |name| fields.iter().any(|field| field == name);
    let hosts = has("host_id");
    (BASE.into_iter().all(has)
        && hosts == has("host_name")
        && fields.len() <= 10
        && fields
            .iter()
            .enumerate()
            .all(|(i, field)| !fields[..i].contains(field))
        && fields.iter().all(|field| {
            matches!(
                field.as_str(),
                "id" | "ts"
                    | "host_group"
                    | "tier"
                    | "owner"
                    | "src_ip"
                    | "message"
                    | "host_id"
                    | "dst_ip"
                    | "host_name"
            )
        }))
    .then_some(RankShape {
        hosts,
        destination_ip: has("dst_ip"),
    })
}

type Record = (i64, [u8; 32]);

fn projected_leaf(row: &Value, group: &str, shape: RankShape) -> Option<Record> {
    let id = row.get("hot_id")?.as_str()?;
    let parsed = id.parse::<i64>().ok()?;
    let time = row.get("event_time_us")?.as_i64()?;
    let payload = row.get("payload")?.as_object()?;
    if row.get("status")? != "available"
        || parsed.to_string() != id
        || payload.get("host_group")? != group
        || payload.get("id").is_some_and(|v| v != id)
        || payload.get("tier").is_some_and(|v| v != "hot")
        || payload.get("ts").is_some_and(|v| {
            v.as_str()
                .and_then(|s| s.parse::<chrono::DateTime<chrono::Utc>>().ok())
                .is_none_or(|t| t.timestamp_micros() != time)
        })
    {
        return None;
    }
    let mut hash = Sha256::new();
    let mut field = |value: Option<&str>| {
        let mut h = Sha256::new();
        if let Some(s) = value {
            h.update(b"1");
            h.update(s.as_bytes());
        } else {
            h.update(b"0");
        }
        hash.update(h.finalize());
    };
    field(Some(id));
    field(Some(&time.to_string()));
    field(Some(group));
    field(Some("hot"));
    for key in ["owner", "src_ip", "message"] {
        field(Some(payload.get(key)?.as_str()?));
    }
    if shape.hosts {
        for key in ["host_id", "host_name"] {
            let value = payload.get(key)?;
            field(if value.is_null() {
                None
            } else {
                Some(value.as_str()?)
            });
        }
    }
    if shape.destination_ip {
        // The registry commits whether the original contained the key. Both
        // missing and explicit null project to the same physical SQL NULL.
        field(match payload.get("dst_ip") {
            None | Some(Value::Null) => None,
            Some(value) => Some(value.as_str()?),
        });
    }
    Some((parsed, hash.finalize().into()))
}

/// Private digests from one bounded native read under the enrolled authority.
pub struct HuntRankSnapshot {
    entries: Vec<Record>,
    checkpoint: String,
    shape: RankShape,
    group: &'static str,
}

impl HuntRankSnapshot {
    pub fn checkpoint(&self) -> &str {
        &self.checkpoint
    }

    /// Heap capacity retained by a captured snapshot, in addition to the snapshot itself.
    pub fn heap_bytes(&self) -> usize {
        self.entries.capacity() * std::mem::size_of::<Record>() + self.checkpoint.capacity()
    }

    pub fn matches_page(&self, rows: &[Value]) -> bool {
        rows.len() <= 500
            && rows.iter().all(|row| {
                projected_leaf(row, self.group, self.shape).is_some_and(|(id, leaf)| {
                    self.entries
                        .binary_search_by_key(&id, |(key, _)| *key)
                        .ok()
                        .is_some_and(|position| self.entries[position].1 == leaf)
                })
            })
    }
}

fn scan_sql(shape: RankShape, group: &str, capture: bool, nonce: &str) -> String {
    let mut fields = vec![
        ("id", "Int64", "toString(id)"),
        (
            "ts",
            "DateTime64(6, 'UTC')",
            "toString(toUnixTimestamp64Micro(ts))",
        ),
        ("host_group", "String", "host_group"),
        ("tier", "String", "tier"),
        ("owner", "String", "owner"),
        ("src_ip", "String", "src_ip"),
        ("message", "String", "message"),
    ];
    if shape.hosts {
        fields.extend([
            ("host_id", "Nullable(String)", "host_id"),
            ("host_name", "Nullable(String)", "host_name"),
        ]);
    }
    if shape.destination_ip {
        fields.push(("dst_ip", "Nullable(String)", "dst_ip"));
    }
    let framed = fields
        .iter()
        .map(|(_, type_name, expr)| {
            if *type_name == "Nullable(String)" {
                format!("SHA256(if(isNull({expr}),'0',concat('1',assumeNotNull({expr}))))")
            } else {
                format!("SHA256(concat('1',{expr}))")
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    let types = fields
        .iter()
        .map(|(name, ty, _)| format!("toTypeName({name})='{}'", ty.replace(char::from(39), "''")))
        .collect::<Vec<_>>()
        .join(" AND ");
    // Eight records per output row keep a million-row capture under the
    // enrolled 200,000-row result limit. Fixed lookahead consumes the ordered
    // input once. Accumulating all digests inside a native groupArray would
    // exceed the 100 MB native memory ceiling.
    let lookahead = (0..CHUNK_ROWS)
        .map(|i| format!("leadInFrame(record,{i},'') OVER batch AS r{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let records = (0..CHUNK_ROWS)
        .map(|i| format!("r{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let following = CHUNK_ROWS;
    let limit = MAX_ROWS + 1;
    let chunks = format!("SELECT toInt32(intDiv(rn-1,{CHUNK_ROWS})) AS ordinal,toInt32(if(n>{CHUNK_ROWS},{CHUNK_ROWS},-toInt32(n))) AS size,
        if(good,packed,'') AS content FROM (
        SELECT concat({records}) AS packed,rn,n,good FROM (
          SELECT row_number() OVER batch AS rn,count() OVER batch AS n,min(correct) OVER batch AS good,{lookahead} FROM (
            SELECT id,({types}) AS correct,
            concat(unhex(leftPad(hex(reinterpretAsUInt64(id)),16,'0')),SHA256(concat({framed}))) AS record
            FROM logs.events_ice_v WHERE host_group='{group}' AND tier='hot' ORDER BY id LIMIT {limit}
          ) WINDOW batch AS (ROWS BETWEEN CURRENT ROW AND {following} FOLLOWING)
        ) WHERE modulo(rn-1,{CHUNK_ROWS})=0
      )");
    // concat(FixedString,'') preserves every byte. Both toString(FixedString)
    // and arrayStringConcat(Array(FixedString)) strip trailing NULs.
    let result = if capture {
        format!("SELECT ordinal,size,hex(content) FROM ({chunks})")
    } else {
        format!("SELECT toInt32(intDiv(ordinal,{CHUNKS_PER_GROUP})) AS block,
            toInt32(if(min(size)<0,-sum(toInt32(abs(size))),sum(toInt32(abs(size))))),
            if(countIf(length(content)!=40*abs(size))=0,
              hex(SHA256(arrayStringConcat(arrayMap(p->concat(p.2,''),arraySort(groupArray({CHUNKS_PER_GROUP})((ordinal,SHA256(content))))),''))),'')
            FROM ({chunks}) GROUP BY block")
    };
    format!("{result} UNION ALL {}", profile_sql(nonce))
}

fn profile_sql(nonce: &str) -> String {
    format!("SELECT toInt32(-1),toInt32(1),
        if(count() BETWEEN 1 AND 4096 AND countIf(length(value)>65536)=0
          AND getSetting('readonly')=1 AND getSetting('max_threads')=1 AND NOT getSetting('use_query_cache')
          AND getSetting('max_memory_usage') BETWEEN 1 AND 536870912
          AND getSetting('max_execution_time') BETWEEN 1 AND 60
          AND getSetting('read_overflow_mode')='throw' AND getSetting('read_overflow_mode_leaf')='throw'
          AND getSetting('sort_overflow_mode')='throw' AND getSetting('group_by_overflow_mode')='throw' AND getSetting('result_overflow_mode')='throw'
          AND getSetting('timeout_overflow_mode')='throw' AND getSetting('timeout_overflow_mode_leaf')='throw',
          concat('{nonce}',hex(SHA256(concat(toString(serverUUID()),char(0),currentUser()))),hex(SHA256(concat(toJSONString(tuple(currentUser(),currentRoles(),enabledRoles(),
             currentProfiles(),enabledProfiles(),toString(serverUUID()))),arrayStringConcat(arraySort(groupArray(4096)(
             concat(SHA256(toJSONString(tuple(name,value,min,max,readonly))),''))),''))))),'') FROM system.settings")
}

// A negative final size proves the window reached the end of the source
// before the FDW returned its last chunk. Empty captures decline enrollment.
fn chunk_length(encoded: i32, last: bool, width: usize) -> Option<usize> {
    if last && (-(width as i32)..0).contains(&encoded) {
        Some((-encoded) as usize)
    } else if !last && encoded == width as i32 {
        Some(width)
    } else {
        None
    }
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode<const N: usize>(input: &[u8]) -> Option<[u8; N]> {
    if input.len() != 2 * N {
        return None;
    }
    let mut out = [0; N];
    for (pair, byte) in input.as_chunks::<2>().0.iter().zip(&mut out) {
        *byte = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

pub(super) async fn observe(
    tx: &Transaction<'_>,
    origin: &Observation,
    group: &'static str,
    shape: RankShape,
    capture: bool,
    scope: &[u8; 32],
) -> Result<Option<HuntRankSnapshot>, Error> {
    if !matches!(group, "dmz" | "data") {
        return Ok(None);
    }
    let mut random = [0; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let nonce = format!("{:032x}", u128::from_be_bytes(random));
    // Reject unsupported native resource and overflow settings before starting
    // a table scan. The data statement returns its own fresh profile witness.
    let before_sql = profile_sql(&nonce);
    let before = tx.query_typed_one("SELECT evidence FROM public.clickhouse_query($1,$2) AS rank_profile(section integer,n integer,evidence text)", &[(&origin.route.server_name,Type::TEXT),(&before_sql,Type::TEXT)]).await?;
    let service = Sha256::digest(format!("{}\0{}", origin.server_uuid, origin.native_user));
    let prefix = format!("{nonce}{service:X}");
    let metadata = before.try_get::<_, &str>(0)?;
    let Some(profile) = metadata
        .strip_prefix(&prefix)
        .and_then(|d| decode::<32>(d.as_bytes()))
    else {
        return Ok(None);
    };
    let sql = scan_sql(shape, group, capture, &nonce);
    let rows = tx.query_typed("SELECT bucket,n,evidence FROM public.clickhouse_query($1,$2) AS scan(bucket integer,n integer,evidence text) ORDER BY bucket",
        &[(&origin.route.server_name,Type::TEXT),(&sql,Type::TEXT)]).await?;
    let Some((meta, data)) = rows.split_first() else {
        return Ok(None);
    };
    if meta.try_get::<_, &str>(2)? != metadata {
        return Ok(None);
    }
    let width = if capture {
        CHUNK_ROWS
    } else {
        CHUNK_ROWS * CHUNKS_PER_GROUP
    };
    if meta.try_get::<_, i32>(0)? != -1 || data.is_empty() || data.len() > MAX_ROWS.div_ceil(width)
    {
        return Ok(None);
    }
    let mut total = 0;
    for (index, row) in data.iter().enumerate() {
        let Some(n) = chunk_length(row.try_get(1)?, index + 1 == data.len(), width) else {
            return Ok(None);
        };
        total += n;
    }
    if total > MAX_ROWS {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(if capture { total } else { 0 });
    let mut root = Sha256::new();
    root.update(b"lookout-ranked-content-v1\0");
    let mut group_hash = Sha256::new();
    let mut group_rows = 0u32;
    for (index, row) in data.iter().enumerate() {
        let ordinal: i32 = row.try_get(0)?;
        let n = row.try_get::<_, i32>(1)?.unsigned_abs();
        let evidence = row.try_get::<_, &str>(2)?.as_bytes();
        if ordinal != index as i32 {
            return Ok(None);
        }
        let (group, size, digest) = if capture {
            if evidence.len() != n as usize * 80 {
                return Ok(None);
            }
            let mut chunk = Sha256::new();
            for pair in evidence.as_chunks::<80>().0 {
                let Some(record) = decode::<40>(pair) else {
                    return Ok(None);
                };
                chunk.update(record);
                let (id, leaf) = record
                    .split_first_chunk::<8>()
                    .ok_or("Malformed native rank ID")?;
                entries.push((i64::from_be_bytes(*id), leaf.try_into()?));
            }
            group_hash.update(chunk.finalize());
            group_rows += n;
            if (index + 1) % CHUNKS_PER_GROUP != 0 && index + 1 < data.len() {
                continue;
            }
            (
                (index / CHUNKS_PER_GROUP) as i32,
                std::mem::take(&mut group_rows),
                group_hash.finalize_reset().into(),
            )
        } else {
            let Some(digest) = decode::<32>(evidence) else {
                return Ok(None);
            };
            (ordinal, n, digest)
        };
        root.update(group.to_be_bytes());
        root.update(size.to_be_bytes());
        root.update(digest);
    }
    if entries.windows(2).any(|p| p[0].0 >= p[1].0) {
        return Ok(None);
    }
    let mut checkpoint = Sha256::new();
    checkpoint.update(b"lookout-ranked-native-scope-v1\0");
    checkpoint.update(scope);
    checkpoint.update(profile);
    checkpoint.update(root.finalize());
    Ok(Some(HuntRankSnapshot {
        entries,
        group,
        shape,
        checkpoint: format!("{:x}", checkpoint.finalize()),
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const HOSTS: RankShape = RankShape {
        hosts: true,
        destination_ip: false,
    };

    #[test]
    fn native_leaf_matches_the_projected_page_including_nulls_and_timestamps() {
        let row = json!({"hot_id":"-7","event_time_us":-12,"status":"available",
            "payload":{"message":"a\u{0}b","owner":"Zoë","src_ip":"127.0.0.1",
            "host_group":"dmz","host_id":null,"host_name":""}});
        let leaf = projected_leaf(&row, "dmz", HOSTS).unwrap();
        assert_eq!(leaf.0, -7);
        // From the enrolled nine-column Antalya SELECT on this row.
        assert_eq!(
            Some(leaf.1),
            decode::<32>(b"44CDD28CBCD5A9117ED9FA4986E538B36C0C4F6AB0CAF829A55FEBE38D436327")
        );
        let mut changed = row.clone();
        changed["payload"]["host_id"] = json!("");
        assert_ne!(projected_leaf(&changed, "dmz", HOSTS), Some(leaf));
        changed = row.clone();
        changed["event_time_us"] = json!(-11);
        assert_ne!(projected_leaf(&changed, "dmz", HOSTS), Some(leaf));
        assert!(projected_leaf(&row, "data", HOSTS).is_none());
    }

    #[test]
    fn destination_ip_binds_nullable_native_value_and_preserves_legacy_shape() {
        let shape = RankShape {
            destination_ip: true,
            ..HOSTS
        };
        let row = json!({"hot_id":"-7","event_time_us":-12,"status":"available",
            "payload":{"message":"a\u{0}b","owner":"Zoë","src_ip":"127.0.0.1",
            "host_group":"dmz","host_id":null,"host_name":""}});
        let missing = projected_leaf(&row, "dmz", shape).unwrap();
        let mut value = row.clone();
        value["payload"]["dst_ip"] = Value::Null;
        assert_eq!(projected_leaf(&value, "dmz", shape), Some(missing));
        value["payload"]["dst_ip"] = json!("");
        assert_ne!(projected_leaf(&value, "dmz", shape), Some(missing));
        value["payload"]["dst_ip"] = json!("203.0.113.8");
        assert_ne!(projected_leaf(&value, "dmz", shape), Some(missing));
        assert_eq!(
            projected_leaf(&value, "dmz", HOSTS),
            projected_leaf(&row, "dmz", HOSTS)
        );
        value["payload"]["dst_ip"] = json!(7);
        assert!(projected_leaf(&value, "dmz", shape).is_none());
    }

    #[test]
    fn only_a_complete_final_native_chunk_closes_a_snapshot() {
        assert_eq!(chunk_length(8, false, 8), Some(8));
        assert_eq!(chunk_length(-8, true, 8), Some(8));
        assert_eq!(chunk_length(-1, true, 8), Some(1));
        for n in [8, 1, 0, -9, i32::MIN] {
            assert_eq!(chunk_length(n, true, 8), None);
        }
        assert_eq!(chunk_length(-8, false, 8), None);
    }

    #[test]
    #[ignore = "requires an explicitly supplied ClickHouse local executable"]
    fn native_capture_and_current_match_across_group_boundary() {
        let engine = std::env::var_os("LOOKOUT_TEST_CLICKHOUSE").unwrap();
        let seed = scan_sql(HOSTS, "dmz", true, "001122");
        let current = scan_sql(HOSTS, "dmz", false, "001122");
        let query = format!("CREATE DATABASE logs;
            CREATE TABLE logs.events_ice_v(id Int64,ts DateTime64(6,'UTC'),host_group String,tier String,
                owner String,src_ip String,message String,host_id Nullable(String),host_name Nullable(String))
                ENGINE=MergeTree ORDER BY id;
            INSERT INTO logs.events_ice_v SELECT number,fromUnixTimestamp64Micro(toInt64(number)),
                if(number=8202,'data','dmz'),'hot','owner','127.0.0.1',concat(toString(number),char(0)),NULL,''
                FROM numbers(8203);
            SET max_memory_usage=100000000,max_execution_time=60,max_result_rows=200000,max_threads=1,readonly=1;
            {seed}; SELECT 'again'; {current}");
        let result = std::process::Command::new(engine)
            .args(["local", "--multiquery", "--query", &query])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let out = String::from_utf8(result.stdout).unwrap();
        let (seed, current) = out.split_once("again\n").unwrap();
        let parse = |s: &str| -> std::collections::BTreeMap<(i32, i32), String> {
            s.lines()
                .map(|line| {
                    let mut fields = line.split('\t');
                    let key = (
                        fields.next().unwrap().parse().unwrap(),
                        fields.next().unwrap().parse().unwrap(),
                    );
                    (key, fields.next().unwrap().to_owned())
                })
                .collect()
        };
        let seed = parse(seed);
        let current = parse(current);
        assert_eq!(
            current.keys().collect::<Vec<_>>(),
            [&(-1, 1), &(0, 8192), &(1, -10)]
        );
        assert_eq!(seed[&(-1, 1)], current[&(-1, 1)]);
        assert!(seed[&(-1, 1)].starts_with("001122"));
        let chunks: Vec<_> = seed.range((0, 0)..).collect();
        for (index, group) in chunks.chunks(CHUNKS_PER_GROUP).enumerate() {
            let mut hash = Sha256::new();
            for (_, records) in group {
                let mut chunk = Sha256::new();
                for record in records.as_bytes().as_chunks::<80>().0 {
                    chunk.update(decode::<40>(record).unwrap());
                }
                hash.update(chunk.finalize());
            }
            let size = if index == 0 { 8192 } else { -10 };
            assert_eq!(
                format!("{:X}", hash.finalize()),
                current[&(index as i32, size)]
            );
        }
    }

    #[test]
    #[ignore = "requires an explicitly supplied ClickHouse local executable"]
    fn native_destination_profile_changes_only_the_losing_row_commitment() {
        let engine = std::env::var_os("LOOKOUT_TEST_CLICKHOUSE").unwrap();
        for hosts in [false, true] {
            let shape = RankShape {
                hosts,
                destination_ip: true,
            };
            let capture = scan_sql(shape, "dmz", true, "001122");
            let current = scan_sql(shape, "dmz", false, "001122");
            let query = format!("CREATE DATABASE logs;
                CREATE TABLE logs.events_ice_v(id Int64,ts DateTime64(6,'UTC'),host_group String,tier String,
                    owner String,src_ip String,message String,dst_ip Nullable(String),
                    host_id Nullable(String),host_name Nullable(String)) ENGINE=MergeTree ORDER BY id;
                INSERT INTO logs.events_ice_v SELECT number,fromUnixTimestamp64Micro(toInt64(number)),'dmz',
                    'hot','blue','127.0.0.1','original',NULL,NULL,'' FROM numbers(501);
                {capture}; SELECT 'before'; {current}; SELECT 'after';
                ALTER TABLE logs.events_ice_v UPDATE dst_ip='203.0.113.8' WHERE id=500 SETTINGS mutations_sync=2;
                {current}");
            let output = std::process::Command::new(&engine)
                .args(["local", "--multiquery", "--query", &query])
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let out = String::from_utf8(output.stdout).unwrap();
            let (capture, checks) = out.split_once("before\n").unwrap();
            let (before, after) = checks.split_once("after\n").unwrap();
            let block = |text: &str| {
                text.lines()
                    .find(|line| line.starts_with("0\t"))
                    .unwrap()
                    .to_owned()
            };
            let record = block(capture);
            let records = record.rsplit_once('\t').unwrap().1;
            let row = json!({"hot_id":"0","event_time_us":0,"status":"available",
                "payload":{"message":"original","owner":"blue","src_ip":"127.0.0.1","host_group":"dmz",
                    "host_id":null,"host_name":""}});
            assert_eq!(
                decode::<32>(&records.as_bytes()[16..80]).unwrap(),
                projected_leaf(&row, "dmz", shape).unwrap().1
            );
            assert_ne!(block(before), block(after));
        }
    }

    #[test]
    fn unsupported_projection_never_reads_the_native_table() {
        assert!(rank_shape(&["message".into()]).is_none());
        let cols = ["message", "owner", "src_ip", "host_group"].map(String::from);
        assert_eq!(rank_shape(&cols), Some(false));
        for hosts in [false, true] {
            for destination_ip in [false, true] {
                let mut fields = cols.to_vec();
                if hosts {
                    fields.extend(["host_id", "host_name"].map(String::from));
                }
                if destination_ip {
                    fields.push("dst_ip".to_owned());
                }
                assert_eq!(
                    projection(&fields),
                    Some(RankShape {
                        hosts,
                        destination_ip
                    })
                );
                fields.push("src_ip".to_owned());
                assert!(projection(&fields).is_none());
            }
        }
        let mut partial = cols.to_vec();
        partial.push("host_id".into());
        assert_eq!(rank_shape(&partial), None);
    }
}
