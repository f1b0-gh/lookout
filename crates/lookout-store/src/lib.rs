//! Durable investigation storage. Authentication and query admission are owned by
//! the service adapters; this crate must not create either authority from JSON.
pub const MIGRATION: &str = include_str!("../migrations/0001_investigations.sql");
const MIGRATIONS: [(i32, &str); 10] = [
    (1, MIGRATION),
    (2, include_str!("../migrations/0002_alert_context.sql")),
    (3, include_str!("../migrations/0003_rule_registry.sql")),
    (4, include_str!("../migrations/0004_investigation_loop.sql")),
    (5, include_str!("../migrations/0005_registry_workflow.sql")),
    (
        6,
        include_str!("../migrations/0006_registry_site_qualification.sql"),
    ),
    (7, include_str!("../migrations/0007_saved_search.sql")),
    (
        8,
        include_str!("../migrations/0008_detectr_publications.sql"),
    ),
    (
        9,
        include_str!("../migrations/0009_detectr_observations.sql"),
    ),
    (
        10,
        include_str!("../migrations/0010_reviewed_site_route.sql"),
    ),
];
mod investigation;
pub use investigation::{QuestionCommand, StatusCommand, canonical_id};
mod read;
pub mod registry;
pub mod saved_search;

pub mod site_alerts;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_postgres::{
    Client, Transaction,
    types::{ToSql, Type},
};

#[derive(Debug)]
pub enum Error {
    Denied,
    Conflict,
    Invalid,
    Database(tokio_postgres::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Denied => f.write_str("Investigation access denied"),
            Self::Conflict => f.write_str("Investigation operation conflicts"),
            Self::Invalid => f.write_str("Invalid investigation input"),
            Self::Database(error) => write!(f, "Investigation database: {error}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(error) => Some(error),
            _ => None,
        }
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        Self::Database(e)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

/// Apply pending migrations atomically with a dedicated migration connection.
/// Runtime connections need data privileges only. Refuse unknown or edited history.
pub async fn migrate(client: &mut Client) -> Result<()> {
    let tx = client.transaction().await?;
    tx.batch_execute("SET LOCAL search_path=pg_catalog").await?;
    tx.query_one("SELECT pg_advisory_xact_lock(824722)", &[])
        .await?;
    let exists: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname='lookout')",
            &[],
        )
        .await?
        .get(0);
    let applied = if exists {
        let history: bool = tx
            .query_one(
                "SELECT pg_catalog.to_regclass('lookout.schema_version') IS NOT NULL",
                &[],
            )
            .await?
            .get(0);
        if !history {
            return Err(Error::Conflict);
        }
        let versions = tx
            .query(
                "SELECT version,checksum FROM lookout.schema_version ORDER BY version LIMIT $1",
                &[&i64::try_from(MIGRATIONS.len() + 1).map_err(|_| Error::Invalid)?],
            )
            .await?;
        // Read one past the known versions to detect unsupported history.
        // Validate the entire applied prefix before running any pending DDL.
        if versions.is_empty() || versions.len() > MIGRATIONS.len() {
            return Err(Error::Conflict);
        }
        for (row, (version, sql)) in versions.iter().zip(&MIGRATIONS) {
            if row.try_get::<_, i32>(0)? != *version
                || row.try_get::<_, String>(1)? != digest(sql.as_bytes())
            {
                return Err(Error::Conflict);
            }
        }
        versions.len()
    } else {
        0
    };
    for (version, sql) in MIGRATIONS.iter().skip(applied) {
        tx.batch_execute(sql).await?;
        let checksum = digest(sql.as_bytes());
        tx.execute(
            "INSERT INTO lookout.schema_version(version,checksum) VALUES($1,$2)",
            &[version, &checksum],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Trusted adapter input, never accepted as a caller-supplied execution receipt.
#[derive(Clone, Serialize)]
pub struct CompletedQuery {
    pub sql: String,
    pub source: Value,
    pub policy: Value,
    pub scope: Value,
    pub rows: Vec<Value>,
    pub complete: bool,
}
#[derive(Clone, Serialize)]
pub struct SaveEvidence {
    pub query_id: String,
    pub request_key: String,
    pub label: String,
    pub note: String,
    pub row_indices: Vec<usize>,
}
#[derive(Debug, Deserialize, Serialize, PartialEq)]
pub struct Saved {
    pub evidence_id: String,
    pub note_id: String,
    pub revision: i64,
}
pub struct Store {
    client: Client,
}
pub struct CaseMembership {
    pub team_id: String,
    pub actor_id: String,
}
impl Store {
    pub fn new(client: Client) -> Self {
        Self { client }
    }
    /// Only the authentication adapter supplies this issuer/subject pair.
    /// Unknown identities are not enrolled implicitly by signing in.
    pub async fn actor_for_identity(&self, issuer: &str, subject: &str) -> Result<String> {
        self.client
            .query_typed_opt(
                "SELECT id::text FROM lookout.actor WHERE issuer=$1 AND subject=$2 AND active",
                &[(&issuer, Type::TEXT), (&subject, Type::TEXT)],
            )
            .await?
            .ok_or(Error::Denied)?
            .try_get(0)
            .map_err(Error::Database)
    }
    /// The newest 200 alert references visible through current team membership.
    /// Resource policy must still be enforced by the service before release.
    pub async fn alerts(&self, actor: &str) -> Result<Value> {
        let row = self
            .client
            .query_typed_opt(
                concat!(include_str!("alerts.sql"), " AND u.id=$1::text::uuid"),
                &[(&actor, Type::TEXT)],
            )
            .await?;
        match row {
            Some(row) => Ok(row.try_get(0)?),
            None => Ok(json!([])),
        }
    }
    /// Resolve the signed-in actor and current memberships in one snapshot.
    /// An unknown or disabled actor is distinct from a member with no alerts.
    pub async fn alerts_for_identity(&self, issuer: &str, subject: &str) -> Result<Value> {
        let row = self
            .client
            .query_typed_opt(
                concat!(
                    include_str!("alerts.sql"),
                    " AND u.issuer=$1 AND u.subject=$2"
                ),
                &[(&issuer, Type::TEXT), (&subject, Type::TEXT)],
            )
            .await?
            .ok_or(Error::Denied)?;
        Ok(row.try_get(0)?)
    }
    pub async fn create_case(&mut self, actor: &str, alert: &str, title: &str) -> Result<String> {
        self.create_case_inner(actor, alert, title, None).await
    }
    /// A stable retry key cannot create a second case or change its original title.
    pub async fn create_case_once(
        &mut self,
        actor: &str,
        alert: &str,
        title: &str,
        key: &str,
    ) -> Result<String> {
        self.create_case_inner(actor, alert, title, Some(key)).await
    }
    async fn create_case_inner(
        &mut self,
        actor: &str,
        alert: &str,
        title: &str,
        key: Option<&str>,
    ) -> Result<String> {
        if !bounded(title, 256) || key.is_some_and(|k| !bounded(k, 128)) {
            return Err(Error::Invalid);
        }
        let tx = self.client.transaction().await?;
        let row = tx
            .query_typed_opt(
                "SELECT a.team_id::text FROM lookout.alert_reference a
            JOIN lookout.membership m ON m.team_id=a.team_id
            JOIN lookout.actor u ON u.id=m.actor_id
            WHERE a.id=$1::text::uuid AND m.actor_id=$2::text::uuid AND m.active AND u.active
            FOR SHARE OF a,m,u",
                &[(&alert, Type::TEXT), (&actor, Type::TEXT)],
            )
            .await?
            .ok_or(Error::Denied)?;
        let team: String = row.try_get(0)?;
        let request = digest(
            &serde_json::to_vec(&json!({"operation":"case.create","alert":alert,"title":title}))
                .map_err(|_| Error::Invalid)?,
        );
        if let Some(key) = key
            && let Some(result) = previous_operation(&tx, actor, key, &request).await?
        {
            let id = result
                .get("case_id")
                .and_then(Value::as_str)
                .ok_or(Error::Invalid)?
                .to_owned();
            tx.commit().await?;
            return Ok(id);
        }
        let id: String = tx
            .query_typed_one(
                "INSERT INTO lookout.investigation(team_id,alert_id,title,created_by)
            VALUES($1::text::uuid,$2::text::uuid,$3,$4::text::uuid) RETURNING id::text",
                &[
                    (&team, Type::TEXT),
                    (&alert, Type::TEXT),
                    (&title, Type::TEXT),
                    (&actor, Type::TEXT),
                ],
            )
            .await?
            .try_get(0)?;
        tx.execute_typed(
            "INSERT INTO lookout.activity(investigation_id,actor_id,kind,detail)
             VALUES($1::text::uuid,$2::text::uuid,'case_created',$3)",
            &[
                (&id, Type::TEXT),
                (&actor, Type::TEXT),
                (&json!({"alert_id":alert}), Type::JSONB),
            ],
        )
        .await?;
        if let Some(key) = key {
            record_operation(&tx, actor, key, &request, &json!({"case_id":id})).await?;
        }
        tx.commit().await?;
        Ok(id)
    }
    /// Current membership preflight without loading any retained evidence.
    /// The subsequent write must independently recheck membership atomically.
    pub async fn check_case_for_identity(
        &self,
        issuer: &str,
        subject: &str,
        case: &str,
    ) -> Result<()> {
        self.case_team_for_identity(issuer, subject, case)
            .await
            .map(|_| ())
    }
    /// Current case scope without loading notes, evidence or retained queries.
    pub async fn case_team_for_identity(
        &self,
        issuer: &str,
        subject: &str,
        case: &str,
    ) -> Result<String> {
        self.case_membership_for_identity(issuer, subject, case)
            .await
            .map(|membership| membership.team_id)
    }
    /// Resolve the case team and its active actor from the verified issuer and subject.
    pub async fn case_membership_for_identity(
        &self,
        issuer: &str,
        subject: &str,
        case: &str,
    ) -> Result<CaseMembership> {
        let params: [(&(dyn ToSql + Sync), Type); 3] = [
            (&issuer, Type::TEXT),
            (&subject, Type::TEXT),
            (&case, Type::TEXT),
        ];
        let rows = self
            .client
            .query_typed(
                "SELECT i.team_id::text, a.id::text FROM lookout.investigation i
             JOIN lookout.membership m ON m.team_id=i.team_id
             JOIN lookout.actor a ON a.id=m.actor_id
             WHERE i.id=$3::text::uuid AND a.issuer=$1 AND a.subject=$2
                 AND m.active AND a.active FOR SHARE OF i,m,a",
                &params,
            )
            .await?;
        let row = rows.first().ok_or(Error::Denied)?;
        Ok(CaseMembership {
            team_id: row.try_get(0)?,
            actor_id: row.try_get(1)?,
        })
    }
    /// Trusted service input: the issuer and subject come from the original
    /// authenticated query, never from a browser-supplied actor identifier.
    pub async fn record_query_for_identity(
        &self,
        issuer: &str,
        subject: &str,
        case: &str,
        query: &CompletedQuery,
    ) -> Result<String> {
        let digest = query_digest(query)?;
        let rows = json!(query.rows);
        // One implicit transaction: the same locked current actor, membership
        // and case authorize the insertion. Explicit parameter types avoid a
        // separate prepare exchange on the guarded publication connection.
        let params: [(&(dyn ToSql + Sync), Type); 9] = [
            (&issuer, Type::TEXT),
            (&subject, Type::TEXT),
            (&case, Type::TEXT),
            (&query.sql, Type::TEXT),
            (&query.source, Type::JSONB),
            (&query.policy, Type::JSONB),
            (&query.scope, Type::JSONB),
            (&rows, Type::JSONB),
            (&digest, Type::TEXT),
        ];
        let inserted = self.client.query_typed(
            "WITH permitted AS MATERIALIZED (
                SELECT i.id AS investigation_id,a.id AS actor_id
                FROM lookout.investigation i
                JOIN lookout.membership m ON m.team_id=i.team_id
                JOIN lookout.actor a ON a.id=m.actor_id
                WHERE i.id=$3::text::uuid AND a.issuer=$1 AND a.subject=$2
                    AND m.active AND a.active FOR SHARE OF i,m,a
            )
            INSERT INTO lookout.query_execution(investigation_id,actor_id,sql,source,policy,scope,rows,digest,completion)
            SELECT investigation_id,actor_id,$4,$5,$6,$7,$8,$9,'confirmed' FROM permitted
            RETURNING id::text", &params
        ).await?;
        inserted
            .first()
            .ok_or(Error::Denied)?
            .try_get(0)
            .map_err(Error::Database)
    }
    pub async fn record_query(
        &mut self,
        actor: &str,
        case: &str,
        query: &CompletedQuery,
    ) -> Result<String> {
        let digest = query_digest(query)?;
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        let id:String=tx.query_one("INSERT INTO lookout.query_execution(investigation_id,actor_id,sql,source,policy,scope,rows,digest,completion)
            VALUES($1::text::uuid,$2::text::uuid,$3,$4,$5,$6,$7,$8,'confirmed') RETURNING id::text",
            &[&case,&actor,&query.sql,&query.source,&query.policy,&query.scope,&json!(query.rows),&digest]).await?.get(0);
        tx.commit().await?;
        Ok(id)
    }
    /// Protected input for the service's current data/field-policy check before
    /// saving. Membership and original query ownership do not authorize delivery.
    pub async fn query_for_save(
        &self,
        actor: &str,
        case: &str,
        query: &str,
    ) -> Result<CompletedQuery> {
        let row = self
            .client
            .query_typed_opt(
                "SELECT q.sql,q.source,q.policy,q.scope,q.rows FROM lookout.query_execution q \
             JOIN lookout.investigation i ON i.id=q.investigation_id \
             JOIN lookout.actor a ON a.id=q.actor_id \
             JOIN lookout.membership m ON m.actor_id=a.id AND m.team_id=i.team_id \
             WHERE a.id=$1::text::uuid AND i.id=$2::text::uuid AND q.id=$3::text::uuid \
             AND a.active AND m.active AND q.completion='confirmed' FOR SHARE OF i,m,a,q",
                &[
                    (&actor as &(dyn ToSql + Sync), Type::TEXT),
                    (&case, Type::TEXT),
                    (&query, Type::TEXT),
                ],
            )
            .await?
            .ok_or(Error::Denied)?;
        let result = CompletedQuery {
            sql: row.try_get(0)?,
            source: row.try_get(1)?,
            policy: row.try_get(2)?,
            scope: row.try_get(3)?,
            rows: serde_json::from_value(row.try_get(4)?).map_err(|_| Error::Invalid)?,
            complete: true,
        };
        // The same shape/size contract applies to protected records loaded for
        // a later operation. This validates data; it creates no live authority.
        query_digest(&result)?;
        Ok(result)
    }

    pub async fn save(&mut self, actor: &str, case: &str, command: &SaveEvidence) -> Result<Saved> {
        if !bounded(&command.request_key, 128)
            || !bounded(&command.label, 256)
            || !bounded(&command.note, 8192)
            || command.row_indices.is_empty()
            || command.row_indices.len() > 500
        {
            return Err(Error::Invalid);
        }
        let request = digest(
            &serde_json::to_vec(&json!({"case":case,"command":command}))
                .map_err(|_| Error::Invalid)?,
        );
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, true).await?;
        if let Some(result) = previous_operation(&tx, actor, &command.request_key, &request).await?
        {
            let saved = serde_json::from_value(result).map_err(|_| Error::Invalid)?;
            tx.commit().await?;
            return Ok(saved);
        }
        let query=tx.query_opt("SELECT rows FROM lookout.query_execution WHERE id=$1::text::uuid AND investigation_id=$2::text::uuid AND actor_id=$3::text::uuid AND completion='confirmed'",&[&command.query_id,&case,&actor]).await?.ok_or(Error::Denied)?;
        let rows: Value = query.get(0);
        let mut indices = std::collections::BTreeSet::new();
        let mut selected = Vec::new();
        for index in &command.row_indices {
            if !indices.insert(index) {
                return Err(Error::Invalid);
            }
            selected.push(
                rows.as_array()
                    .and_then(|r| r.get(*index))
                    .ok_or(Error::Invalid)?
                    .clone(),
            );
        }
        let rows = json!(selected);
        let row_digest = digest(&serde_json::to_vec(&rows).map_err(|_| Error::Invalid)?);
        let revision:i64=tx.query_one("UPDATE lookout.investigation SET revision=revision+1 WHERE id=$1::text::uuid RETURNING revision",&[&case]).await?.get(0);
        let evidence_id:String=tx.query_one("INSERT INTO lookout.evidence(investigation_id,query_id,actor_id,label,rows,digest) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4,$5,$6) RETURNING id::text",&[&case,&command.query_id,&actor,&command.label,&rows,&row_digest]).await?.get(0);
        let note_id:String=tx.query_one("INSERT INTO lookout.note(investigation_id,evidence_id,actor_id,body) VALUES($1::text::uuid,$2::text::uuid,$3::text::uuid,$4) RETURNING id::text",&[&case,&evidence_id,&actor,&command.note]).await?.get(0);
        let saved = Saved {
            evidence_id,
            note_id,
            revision,
        };
        let result = json!(saved);
        tx.execute("INSERT INTO lookout.activity(investigation_id,actor_id,kind,detail) VALUES($1::text::uuid,$2::text::uuid,'evidence_and_note_saved',$3)",&[&case,&actor,&result]).await?;
        record_operation(&tx, actor, &command.request_key, &request, &result).await?;
        tx.commit().await?;
        Ok(saved)
    }
    /// Service must also enforce current resource/field policy before releasing
    /// retained evidence. Membership is a storage boundary, not a GNAP grant.
    pub async fn read_case(&mut self, actor: &str, case: &str) -> Result<Value> {
        let tx = self.client.transaction().await?;
        case_access(&tx, actor, case, false).await?;
        // One SQL statement obtains a coherent case/evidence/note/activity snapshot.
        let view = tx
            .query_one(
                "SELECT jsonb_build_object(
                'id',i.id,'title',i.title,'team_id',i.team_id,'revision',i.revision,
                'status',i.workflow_status,'conclusion',i.conclusion,'alert',to_jsonb(ar),
                'evidence',COALESCE((
                    SELECT jsonb_agg(jsonb_build_object(
                        'id',e.id,'label',e.label,'actor_id',e.actor_id,'actor_name',u.display_name,
                        'rows',e.rows,'digest',e.digest,'recorded_at',e.recorded_at,
                        'query_id',q.id,'sql',q.sql,'source',q.source,'policy',q.policy,
                        'scope',q.scope,'query_digest',q.digest) ORDER BY e.recorded_at,e.id)
                    FROM lookout.evidence e JOIN lookout.query_execution q ON q.id=e.query_id
                    JOIN lookout.actor u ON u.id=e.actor_id WHERE e.investigation_id=i.id
                ),'[]'::jsonb),
                'notes',COALESCE((
                    SELECT jsonb_agg(to_jsonb(n) || jsonb_build_object('actor_name',u.display_name)
                        ORDER BY n.recorded_at,n.id)
                    FROM lookout.note n JOIN lookout.actor u ON u.id=n.actor_id
                    WHERE n.investigation_id=i.id
                ),'[]'::jsonb),
                'activity',COALESCE((
                    SELECT jsonb_agg(to_jsonb(a) || jsonb_build_object('actor_name',u.display_name)
                        ORDER BY a.id)
                    FROM lookout.activity a JOIN lookout.actor u ON u.id=a.actor_id
                    WHERE a.investigation_id=i.id
                ),'[]'::jsonb))
            FROM lookout.investigation i JOIN lookout.alert_reference ar
                ON ar.id=i.alert_id AND ar.team_id=i.team_id WHERE i.id=$1::text::uuid",
                &[&case],
            )
            .await?
            .get(0);
        tx.commit().await?;
        Ok(view)
    }
}

fn bounded(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max
}
fn query_digest(query: &CompletedQuery) -> Result<String> {
    if !query.complete
        || !bounded(&query.sql, 32768)
        || query.rows.len() > 500
        || !query.source.is_object()
        || !query.policy.is_object()
        || !query.scope.is_object()
    {
        return Err(Error::Invalid);
    }
    let bytes = serde_json::to_vec(query).map_err(|_| Error::Invalid)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(Error::Invalid);
    }
    Ok(digest(&bytes))
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
async fn case_access(tx: &Transaction<'_>, actor: &str, case: &str, write: bool) -> Result<()> {
    let mode = if write { "UPDATE" } else { "SHARE" };
    tx.query_typed_opt(
        &format!(
            "SELECT m.actor_id FROM lookout.investigation i
        JOIN lookout.membership m ON m.team_id=i.team_id JOIN lookout.actor a ON a.id=m.actor_id
        WHERE i.id=$1::text::uuid AND m.actor_id=$2::text::uuid AND m.active AND a.active
        FOR SHARE OF m,a FOR {mode} OF i"
        ),
        &[(&case, Type::TEXT), (&actor, Type::TEXT)],
    )
    .await?
    .ok_or(Error::Denied)?;
    Ok(())
}

// Callers lock current membership and any case first. Keep lock acquisition
// and receipt lookup in separate statements so a waiter sees the preceding
// commit under READ COMMITTED. Typed parameters avoid a separate prepare
// exchange on these short-lived, publication-guarded connections.
async fn previous_operation(
    tx: &Transaction<'_>,
    actor: &str,
    key: &str,
    request: &str,
) -> Result<Option<Value>> {
    tx.query_typed_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
        &[(&format!("{actor}/{key}"), Type::TEXT)],
    )
    .await?;
    let Some(row) = tx
        .query_typed_opt(
            "SELECT request_digest,result FROM lookout.operation
         WHERE actor_id=$1::text::uuid AND request_key=$2",
            &[(&actor, Type::TEXT), (&key, Type::TEXT)],
        )
        .await?
    else {
        return Ok(None);
    };
    if row.try_get::<_, &str>(0)? != request {
        return Err(Error::Conflict);
    }
    Ok(Some(row.try_get(1)?))
}

async fn record_operation(
    tx: &Transaction<'_>,
    actor: &str,
    key: &str,
    request: &str,
    result: &Value,
) -> Result<()> {
    tx.execute_typed(
        "INSERT INTO lookout.operation(actor_id,request_key,request_digest,result)
         VALUES($1::text::uuid,$2,$3,$4)",
        &[
            (&actor, Type::TEXT),
            (&key, Type::TEXT),
            (&request, Type::TEXT),
            (result, Type::JSONB),
        ],
    )
    .await?;
    Ok(())
}
