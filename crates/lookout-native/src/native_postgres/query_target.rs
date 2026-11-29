//! Bind a fixed gateway relation to its checked native participant.
//! This does not identify an FDW remote engine or choose a production host mapping.
use super::{
    Observation,
    adoption::{hex_digest, profile_digest},
    observe,
};
use lo_control::{cas::Error, journal::AuthorityEvidence};
use lo_pdp_sdk::{ExecutionTarget, TargetGeneration};
use serde_json::{Value, json};
use tokio_postgres::Transaction;

// All names here are trusted gateway inputs. The current transaction has already
// locked the ordinary table; forced RLS, exact policy-role membership and the
// original service/profile must all match before analytical planning.
const PROFILE: &str = "SELECT c.oid, p.polname::pg_catalog.text,
 CASE WHEN pg_catalog.octet_length(pg_catalog.pg_get_expr(p.polqual,p.polrelid)) OPERATOR(pg_catalog.<=) 4096
      THEN pg_catalog.pg_get_expr(p.polqual,p.polrelid) END,
 c.relkind OPERATOR(pg_catalog.=) 'r' AND c.relrowsecurity AND c.relforcerowsecurity
 AND p.polpermissive AND p.polcmd OPERATOR(pg_catalog.=) '*' AND p.polwithcheck IS NULL
 AND p.polroles OPERATOR(pg_catalog.=) ARRAY[(SELECT oid FROM pg_catalog.pg_roles WHERE rolname OPERATOR(pg_catalog.=) CURRENT_USER)]
 AND (SELECT pg_catalog.count(*) FROM pg_catalog.pg_policy a WHERE a.polrelid OPERATOR(pg_catalog.=) c.oid) OPERATOR(pg_catalog.=) 1,
 pg_catalog.current_setting('transaction_isolation') OPERATOR(pg_catalog.=) 'read committed'
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace
JOIN pg_catalog.pg_policy p ON p.polrelid OPERATOR(pg_catalog.=) c.oid
WHERE n.nspname OPERATOR(pg_catalog.=) $1 AND c.relname OPERATOR(pg_catalog.=) $2 LIMIT 2";

fn generation(value: &TargetGeneration, source: &str) -> bool {
    matches!(value, TargetGeneration::Observed { source: actual, .. } if actual == source)
}

/// AuthorityEvidence has private construction from actual checked LO owners.
/// Its bounded document is consumed only as historical linkage; independent
/// native-work guards continue checking current authority around every poll.
/// With no PostgreSQL source, legacy/synthetic fixture behavior is unchanged;
/// this is not qualification of those profiles. Multiple PostgreSQL sources need
/// an explicit host route mapping and are refused by this single-table profile.
pub async fn verify_query_target(
    tx: &Transaction<'_>,
    original: &Observation,
    authority: &AuthorityEvidence,
    schema: &str,
    table: &str,
) -> Result<Value, Error> {
    let evidence: Value = serde_json::from_slice(&authority.document()?)?;
    let Some((id, target)) = select_target(&evidence, None)? else {
        return Ok(Value::Null);
    };
    verify_selected(tx, original, id, target, schema, table).await
}

fn select_target(
    evidence: &Value,
    participant: Option<&str>,
) -> Result<Option<(String, ExecutionTarget)>, Error> {
    if participant == Some("") {
        return Err("Native participant ID is empty".into());
    }
    let members = evidence["participants"]
        .as_array()
        .ok_or("Query target requires an enrolled cohort")?;
    let mut candidate = None;
    for member in members {
        if participant.is_some_and(|id| member["required"]["id"].as_str() != Some(id)) {
            continue;
        }
        let target: ExecutionTarget = serde_json::from_value(member["state"]["target"].clone())?;
        if !generation(&target.native_incarnation, "postgresql:service-metadata") {
            continue;
        }
        if candidate.is_some()
            || !generation(&target.semantic_profile, "postgresql:single-policy-v1")
            || !generation(
                &target.account_mapping,
                "postgresql:metadata-reader-and-policy-role",
            )
        {
            return Err("Ambiguous or unsupported PostgreSQL query target profile".into());
        }
        let id = member["required"]["id"]
            .as_str()
            .ok_or("Missing native participant ID")?;
        candidate = Some((id.to_owned(), target));
    }
    if participant.is_some() && candidate.is_none() {
        return Err("Named PostgreSQL query participant is not enrolled".into());
    }
    Ok(candidate)
}

/// Trusted host routing selects an original member, never a matching-looking
/// replacement. Unlike the legacy fixture path, this requires a native proof.
pub async fn verify_named_query_target(
    tx: &Transaction<'_>,
    original: &Observation,
    authority: &AuthorityEvidence,
    participant: &str,
    schema: &str,
    table: &str,
) -> Result<Value, Error> {
    let evidence: Value = serde_json::from_slice(&authority.document()?)?;
    let (id, target) = select_target(&evidence, Some(participant))?
        .ok_or("Named PostgreSQL query participant is unavailable")?;
    verify_selected(tx, original, id, target, schema, table).await
}

async fn verify_selected(
    tx: &Transaction<'_>,
    original: &Observation,
    id: String,
    target: ExecutionTarget,
    schema: &str,
    table: &str,
) -> Result<Value, Error> {
    let actual = observe(tx, &original.session_role, &original.request_role).await?;
    if &actual != original {
        return Err("Original query connection changed".into());
    }
    let service = TargetGeneration::Observed {
        source: "postgresql:service-metadata".into(),
        value: hex_digest(&serde_json::to_vec(&actual.incarnation())?),
    };
    if target.native_incarnation != service {
        return Err("Query database differs from the enrolled native participant".into());
    }
    let rows = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tx.query_typed(
            PROFILE,
            &[
                (&schema, tokio_postgres::types::Type::TEXT),
                (&table, tokio_postgres::types::Type::TEXT),
            ],
        ),
    )
    .await??;
    let [row] = rows.as_slice() else {
        return Err("Query relation has no exact supported native policy".into());
    };
    if row.try_get::<_, Option<bool>>(3)? != Some(true) || !row.try_get::<_, bool>(4)? {
        return Err("Query relation or role differs from the enrolled policy profile".into());
    }
    let oid: u32 = row.try_get(0)?;
    let policy: String = row.try_get(1)?;
    let expression: String = row
        .try_get::<_, Option<String>>(2)?
        .ok_or("Native policy expression unavailable")?;
    let digest = profile_digest(
        schema,
        table,
        oid,
        &policy,
        &actual.request_role,
        &expression,
    )?;
    let profile = TargetGeneration::Observed {
        source: "postgresql:single-policy-v1".into(),
        value: hex_digest(&digest),
    };
    if target.semantic_profile != profile {
        return Err("Query relation profile differs from the enrolled native participant".into());
    }
    Ok(
        json!({"version":1,"participant":id,"target":target,"schema":schema,"table":table,"relation_oid":oid}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(id: &str) -> Value {
        let observed = |source: &str| TargetGeneration::Observed {
            source: source.into(),
            value: id.into(),
        };
        let target = ExecutionTarget {
            endpoint: format!("https://native.example/{id}"),
            controller_generation: 2,
            native_incarnation: observed("postgresql:service-metadata"),
            semantic_profile: observed("postgresql:single-policy-v1"),
            account_mapping: observed("postgresql:metadata-reader-and-policy-role"),
        };
        json!({"required":{"id":id},"state":{"target":target}})
    }

    #[test]
    fn named_query_target_selects_exact_member_without_relaxing_default_ambiguity() {
        let evidence = json!({"participants":[member("logs"),member("alerts")]});
        assert!(select_target(&evidence, None).is_err());
        let (id, target) = select_target(&evidence, Some("alerts"))
            .expect("explicit enrolled alert participant must be selectable")
            .unwrap();
        assert_eq!(id, "alerts");
        assert_eq!(target.endpoint, "https://native.example/alerts");
        assert!(select_target(&evidence, Some("missing")).is_err());
        assert!(select_target(&evidence, Some("")).is_err());
    }

    #[test]
    fn named_query_target_never_falls_back_to_another_or_synthetic_member() {
        let evidence = json!({"participants":[member("logs")]});
        assert_eq!(select_target(&evidence, None).unwrap().unwrap().0, "logs");
        assert!(
            select_target(&evidence, Some("alerts")).is_err(),
            "wrong participant silently selected"
        );
        let mut synthetic = member("alerts");
        synthetic["state"]["target"]["native_incarnation"]["source"] = json!("synthetic");
        let evidence = json!({"participants":[synthetic]});
        assert!(select_target(&evidence, None).unwrap().is_none());
        assert!(select_target(&evidence, Some("alerts")).is_err());
        let duplicate = json!({"participants":[member("alerts"),member("alerts")]});
        assert!(select_target(&duplicate, Some("alerts")).is_err());
        let mut unsupported = member("alerts");
        unsupported["state"]["target"]["semantic_profile"]["source"] = json!("postgresql:unknown");
        assert!(select_target(&json!({"participants":[unsupported]}), Some("alerts")).is_err());
    }
}
